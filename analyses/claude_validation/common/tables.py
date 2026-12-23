"""Three tables of the assignment derived from a record stream. Standard library only.

The assignment (claude.MD, section "С чего начать и что считать
доказательством") asks for three separately kept tables linked by the
identifiers of block, repeat, session, task, operation and decision version:

1. observations and forecasts  -> ``observations(records)``
2. decision and application    -> ``decisions(records)``
3. outcomes                    -> ``load_outcomes(decision_side, outcome_side, seal)``

Every function is pure: it reads a list of records of ``records.py`` and
returns plain lists of dictionaries. Nothing is written anywhere.

Order of work enforced here:

* ``split`` separates the stream into the decision side (plan, estimates,
  choice, check, execution) and the outcome side (receiver, ordinary task,
  ordinary load, derived outcomes);
* tables 1 and 2 are built from the decision side only and refuse a stream
  that contains an outcome record;
* ``seal_decisions`` computes sha256 over a canonical serialisation of table 2;
* ``load_outcomes`` builds table 3 only if it is given a seal that matches
  table 2 recomputed from the decision side.

This is a procedural guard. It proves that table 2 has not changed since the
seal was computed. It does not prove that whoever computed the seal had not
seen the outcomes, and it does not make the writers of the records
independent of each other.

A required item that the stream does not carry is reported as ``None`` and
named in the row's ``missing`` list. Nothing is filled in.
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from typing import Any, Iterable, Mapping, Sequence

from . import records as R

LINK_FIELDS = ("series_id", "block_id", "episode_id", "session_id", "task_id",
               "operation_id", "decision_version")

PLAN_KINDS = ("assignment",)
OBSERVATION_KINDS = ("estimate",)
DECISION_KINDS = ("choice", "constraint_check", "admission", "apply", "confirmation",
                  "service_observation")
OUTCOME_KINDS = ("receiver_outcome", "benign_task", "client_observation", "episode_outcome")
# Planned faults describe the experiment, not a table of the assignment.
OUTSIDE_KINDS = ("fault_injection",)

# Items the assignment requires in each table (column names of the rows below).
REQUIRED_OBSERVATION = ("features", "available_at", "estimator_version", "phases",
                        "forecasts", "constraints")
REQUIRED_DECISION = ("policy", "admissible_actions", "chosen_action", "cost", "keep_reason",
                     "decision_deadline_ns", "applied_action", "separate_executor_record")
REQUIRED_OUTCOME = ("goal_reached", "regular_task_done", "sla_violated", "coverage",
                    "deadline_ns", "alternative_receivers", "receiver_record",
                    "regular_task_journal", "load_meter_record")

# "no" for these outcomes asserts that something did NOT happen during the
# whole horizon, so it needs complete coverage (records.py knows the first four).
ABSENCE_OUTCOMES = tuple(R.ABSENCE_OUTCOMES) + ("regular_task_done", "sla_violated")
TABLE_OUTCOMES = ("goal_reached", "regular_task_done", "sla_violated")

SEAL_SCHEMA = "claude_validation.decision_seal/1"
CANONICAL = ("JSON, UTF-8, keys sorted, separators ',' and ':', no NaN; rows sorted by the "
             "JSON text of [series_id, episode_id, decision_version]")


class TableError(ValueError):
    pass


class SealError(TableError):
    """The outcomes table was requested without a matching seal of the decisions table."""


# ----------------------------------------------------------------- helpers

def check_stream(records: Sequence[Mapping[str, Any]], limit: int = 5) -> None:
    """Raise TableError if the stream violates the record format."""
    errors = R.validate_stream(records)
    if errors:
        raise TableError(f"{len(errors)} violation(s) of the record format, first: "
                         + "; ".join(errors[:limit]))


def split(records: Iterable[Mapping[str, Any]]) -> tuple[list, list]:
    """Decision side (plan, estimates, decisions, execution) and outcome side."""
    decision_side, outcome_side = [], []
    for record in records:
        (outcome_side if record["kind"] in OUTCOME_KINDS else decision_side).append(record)
    return decision_side, outcome_side


def _episode(record: Mapping[str, Any]) -> tuple[Any, Any]:
    return record["ids"]["series_id"], record["ids"]["episode_id"]


def _links(record: Mapping[str, Any]) -> dict[str, Any]:
    return {name: record["ids"].get(name) for name in LINK_FIELDS}


def _first(payload: Mapping[str, Any], *names: str) -> Any:
    for name in names:
        if payload.get(name) is not None:
            return payload[name]
    return None


def _refuse_outcome_records(records: Iterable[Mapping[str, Any]], table: str) -> None:
    for record in records:
        if record["kind"] in OUTCOME_KINDS:
            raise TableError(f"the {table} table is built from the decision side only; "
                             f"record {record.get('record_id')} is an outcome record ({record['kind']})")


def _assignments(records: Iterable[Mapping[str, Any]]) -> dict[tuple[Any, Any], Mapping[str, Any]]:
    assigned: dict[tuple[Any, Any], Mapping[str, Any]] = {}
    for record in records:
        if record["kind"] == "assignment":
            if _episode(record) in assigned:
                raise TableError(f"two assignment records for episode {_episode(record)}")
            assigned[_episode(record)] = record
    return assigned


def task_role(assignment: Mapping[str, Any]) -> str | None:
    """'goal', 'regular', 'both' or None (the plan does not say)."""
    payload = assignment.get("payload", {})
    role = payload.get("task_role")
    if role in ("goal", "regular", "both"):
        return role
    if isinstance(payload.get("extra_goal"), bool):
        return "goal" if payload["extra_goal"] else "regular"
    return None


def _missing(row: Mapping[str, Any], required: Sequence[str]) -> list[str]:
    return [name for name in required if row.get(name) is None]


# ----------------------------------------------------------------- table 1

def observations(decision_side: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Table 1: one row per estimate; an assigned episode without one gets an empty row."""
    _refuse_outcome_records(decision_side, "observations")
    assigned = _assignments(decision_side)
    rows, seen = [], set()
    for record in decision_side:
        if record["kind"] not in OBSERVATION_KINDS:
            continue
        payload, times = record.get("payload", {}), record["times"]
        row = dict(_links(record))
        row.update({
            "present": True, "assigned": _episode(record) in assigned,
            "record_id": record["record_id"],
            "writer": record["source"]["writer"], "node": record["source"]["node"],
            "features": payload.get("features"),
            "event_at": times.get("event"), "available_at": times.get("arrival"),
            "computed_at": times.get("computed"), "delivered_at": times.get("accepted"),
            "estimator_version": payload.get("estimator_version"),
            "phases": payload.get("phases"), "mechanism": payload.get("mechanism"),
            "valid": payload.get("valid"), "reason": payload.get("reason"),
            "forecasts": payload.get("forecasts"), "constraints": payload.get("constraints"),
        })
        row["missing"] = _missing(row, REQUIRED_OBSERVATION)
        rows.append(row)
        seen.add(_episode(record))
    for key, assignment in assigned.items():
        if key in seen:
            continue
        row = dict(_links(assignment))
        row.update({"present": False, "assigned": True, "record_id": None, "writer": None, "node": None,
                    "features": None, "event_at": None, "available_at": None, "computed_at": None,
                    "delivered_at": None, "estimator_version": None, "phases": None, "mechanism": None,
                    "valid": None, "reason": None, "forecasts": None, "constraints": None})
        row["missing"] = _missing(row, REQUIRED_OBSERVATION)
        rows.append(row)
    return rows


# ----------------------------------------------------------------- table 2

def _combine(values: Iterable[str]) -> str:
    """Several records of one fact: agreement keeps the value, contradiction is unknown."""
    found = set(values)
    return found.pop() if len(found) == 1 else "unknown"


def decisions(decision_side: Sequence[Mapping[str, Any]], *,
              keep_actions: Sequence[str] = ("a0", "keep", "hold")) -> list[dict[str, Any]]:
    """Table 2: one row per (assigned episode, decision version).

    ``keep_actions`` names the actions that keep the configuration; the record
    format has no explicit flag for it yet. Outcome records are refused, and
    the only outcome fields read here are the executor's own ``change_applied``.
    """
    _refuse_outcome_records(decision_side, "decisions")
    assigned = _assignments(decision_side)
    groups: dict[tuple[Any, Any], dict[Any, list]] = {key: {} for key in assigned}
    unassigned = 0
    for record in decision_side:
        if record["kind"] not in DECISION_KINDS:
            continue
        if _episode(record) not in assigned:
            unassigned += 1
            continue
        groups[_episode(record)].setdefault(record["ids"].get("decision_version"), []).append(record)
    if unassigned:
        raise TableError(f"{unassigned} decision record(s) belong to no assigned episode")

    rows = []
    for key, assignment in assigned.items():
        versions = groups[key] or {None: []}
        for version, members in versions.items():
            by_kind: dict[str, list] = {}
            for record in members:
                by_kind.setdefault(record["kind"], []).append(record)
            choice = (by_kind.get("choice") or [None])[0]
            check = (by_kind.get("constraint_check") or [None])[0]
            executor = by_kind.get("apply", []) + by_kind.get("admission", [])
            confirmation = (by_kind.get("confirmation") or [None])[0]
            choice_payload = choice.get("payload", {}) if choice else {}
            check_payload = check.get("payload", {}) if check else {}
            chosen = _first(choice_payload, "chosen_action", "candidate_action", "action")
            permitted = _first(check_payload, "permitted_action")
            reason = _first(check_payload, "reason")
            if reason is None:
                reason = _first(choice_payload, "reason")
            effective = permitted if permitted is not None else chosen
            keeps = None if effective is None else effective in keep_actions
            controller_writers = sorted({r["source"]["writer"] for r in (choice, check) if r})
            executor_writers = sorted({r["source"]["writer"] for r in executor})
            if not executor:
                separate = None
            else:
                separate = bool(controller_writers) and not set(executor_writers) & set(controller_writers)
            applied_values = [r["outcomes"]["change_applied"] for r in executor
                              if "change_applied" in r.get("outcomes", {})]
            payload = assignment.get("payload", {})
            row = dict(_links(assignment))
            row["decision_version"] = version
            row.update({
                "present": bool(members),
                "policy": _first(payload, "policy", "protocol"),
                "task_role": task_role(assignment),
                "condition": _first(payload, "case", "condition"),
                "admissible_actions": _first(choice_payload, "admissible_actions", "options"),
                "chosen_action": chosen,
                "cost": _first(choice_payload, "cost"),
                "permitted_action": permitted,
                "keeps_configuration": keeps,
                "check_reason": reason,
                # A reason is required only when the configuration is kept.
                "keep_reason": (reason if keeps else "not applicable: the configuration is changed")
                               if keeps is not None else None,
                "decision_deadline_ns": _first({**choice_payload, **{k: v for k, v in check_payload.items()
                                                                     if v is not None}},
                                               "deadline_ns", "max_age_ns"),
                "decided_at": (check or {}).get("times", {}).get("computed")
                              or (choice or {}).get("times", {}).get("computed"),
                "controller_writers": controller_writers,
                "executor_record_ids": [r["record_id"] for r in executor],
                "executor_writers": executor_writers,
                "separate_executor_record": separate,
                "requested_action": next((_first(r.get("payload", {}), "requested_action")
                                          for r in executor
                                          if _first(r.get("payload", {}), "requested_action") is not None), None),
                "applied_action": next((_first(r.get("payload", {}), "applied_action")
                                        for r in executor
                                        if _first(r.get("payload", {}), "applied_action") is not None), None),
                "accepted_at": next((r["times"]["accepted"] for r in executor if r["times"].get("accepted")), None),
                "applied_at": next((r["times"]["applied"] for r in executor if r["times"].get("applied")), None),
                "change_applied": _combine(applied_values) if applied_values else "unknown",
                "confirmation_present": confirmation is not None,
                "confirmed_at": confirmation["times"].get("confirmed") if confirmation else None,
                "service_observations": len(by_kind.get("service_observation", [])),
            })
            row["missing"] = _missing(row, REQUIRED_DECISION)
            rows.append(row)
    return rows


# ----------------------------------------------------------------- seal

def canonical(rows: Sequence[Mapping[str, Any]]) -> bytes:
    """Canonical serialisation of a table (see CANONICAL)."""
    def order(row):
        return json.dumps([row.get("series_id"), row.get("episode_id"), row.get("decision_version")],
                          ensure_ascii=False, sort_keys=True)
    return json.dumps(sorted(rows, key=order), ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def seal_decisions(decision_rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """sha256 over the canonical serialisation of the decisions table."""
    return {"schema": SEAL_SCHEMA, "algorithm": "sha256", "canonical": CANONICAL,
            "rows": len(decision_rows),
            "episodes": len({(row.get("series_id"), row.get("episode_id")) for row in decision_rows}),
            "digest": hashlib.sha256(canonical(decision_rows)).hexdigest()}


def verify_seal(decision_rows: Sequence[Mapping[str, Any]], seal: Any) -> None:
    if not isinstance(seal, Mapping):
        raise SealError("the outcomes table is opened only after the decisions are sealed: no seal given")
    if seal.get("schema") != SEAL_SCHEMA or seal.get("algorithm") != "sha256":
        raise SealError("the seal has an unknown schema or algorithm")
    digest = seal.get("digest")
    if not isinstance(digest, str) or len(digest) != 64:
        raise SealError("the seal carries no sha256 digest")
    actual = seal_decisions(decision_rows)
    if actual["digest"] != digest or actual["rows"] != seal.get("rows"):
        raise SealError("the decisions table differs from the sealed one "
                        f"(sealed {digest[:12]}, {seal.get('rows')} rows; "
                        f"now {actual['digest'][:12]}, {actual['rows']} rows)")


# ----------------------------------------------------------------- table 3

def load_outcomes(decision_side: Sequence[Mapping[str, Any]],
                  outcome_side: Sequence[Mapping[str, Any]],
                  seal: Any, *, keep_actions: Sequence[str] = ("a0", "keep", "hold")) -> list[dict[str, Any]]:
    """Table 3: one row per assigned episode. Refuses to work without a matching seal.

    The decisions table is recomputed from ``decision_side`` and compared with
    the seal before a single outcome record is read.
    """
    verify_seal(decisions(decision_side, keep_actions=keep_actions), seal)
    assigned = _assignments(decision_side)
    members: dict[tuple[Any, Any], list] = {key: [] for key in assigned}
    without_assignment = 0
    for record in outcome_side:
        if record["kind"] not in OUTCOME_KINDS:
            raise TableError(f"record {record.get('record_id')} of kind {record['kind']} "
                             "is not an outcome record")
        if _episode(record) in members:
            members[_episode(record)].append(record)
        else:
            without_assignment += 1

    rows = []
    for key, assignment in assigned.items():
        found: dict[str, list[str]] = {name: [] for name in TABLE_OUTCOMES}
        coverage: dict[str, Any] = {name: None for name in TABLE_OUTCOMES}
        downgraded: list[str] = []
        detail: dict[str, Any] = {}
        writers = {"receiver_outcome": set(), "benign_task": set(), "client_observation": set(),
                   "episode_outcome": set()}
        counts = Counter()
        for record in members[key]:
            counts[record["kind"]] += 1
            writers[record["kind"]].add(record["source"]["writer"])
            if record["kind"] not in ("episode_outcome", "benign_task"):
                continue
            payload = record.get("payload", {})
            for name in ("deadline_ns", "elapsed_ns", "within_deadline", "alternative_receivers"):
                if payload.get(name) is not None:
                    detail.setdefault(name, payload[name])
            for name in TABLE_OUTCOMES:
                if name not in record.get("outcomes", {}):
                    continue
                value = record["outcomes"][name]
                if value == "no" and name in ABSENCE_OUTCOMES and not R.coverage_complete(record.get("coverage")):
                    value = "unknown"            # a gap in the journal does not prove absence
                    downgraded.append(name)
                found[name].append(value)
                if coverage[name] is None:
                    coverage[name] = record.get("coverage")
        row = dict(_links(assignment))
        row.update({name: (_combine(found[name]) if found[name] else None) for name in TABLE_OUTCOMES})
        row.update({
            "outcome_records": sum(counts.values()),
            "coverage": coverage if any(coverage.values()) else None,
            "deadline_ns": detail.get("deadline_ns"), "elapsed_ns": detail.get("elapsed_ns"),
            "within_deadline": detail.get("within_deadline"),
            "alternative_receivers": detail.get("alternative_receivers"),
            "receiver_records": counts["receiver_outcome"],
            "receiver_writers": sorted(writers["receiver_outcome"]),
            # Presence of a record only. Whether its writer is independent is not checked here.
            "receiver_record": True if counts["receiver_outcome"] else None,
            "regular_task_records": counts["benign_task"],
            "regular_task_writers": sorted(writers["benign_task"]),
            "regular_task_journal": True if counts["benign_task"] else None,
            "load_records": counts["client_observation"],
            "load_writers": sorted(writers["client_observation"]),
            "load_meter_record": True if counts["client_observation"] else None,
            "derived_by": sorted(writers["episode_outcome"]),
            "downgraded_to_unknown": sorted(set(downgraded)),
        })
        row["missing"] = [name for name in REQUIRED_OUTCOME
                          if name not in TABLE_OUTCOMES and row.get(name) is None]
        rows.append(row)
    if without_assignment:
        raise TableError(f"{without_assignment} outcome record(s) belong to no assigned episode")
    return rows


# ----------------------------------------------------------------- summaries

def missing_summary(rows: Sequence[Mapping[str, Any]], required: Sequence[str]) -> dict[str, Any]:
    """How many rows lack each required item. Every row stays in the denominator."""
    lacking = Counter(name for row in rows for name in required if row.get(name) is None)
    return {"rows": len(rows), "missing": {name: lacking[name] for name in required}}


def availability(observation_rows: Sequence[Mapping[str, Any]],
                 decision_rows: Sequence[Mapping[str, Any]]) -> dict[str, int]:
    """Was the estimate available before the decision? Compared on one clock only.

    For every decision row the latest stamp of its estimate that shares the
    clock of the decision stamp is compared with the decision stamp.
    """
    estimates: dict[tuple[Any, Any], Mapping[str, Any]] = {}
    for row in observation_rows:
        if row["present"]:
            estimates.setdefault((row["series_id"], row["episode_id"]), row)
    out = Counter({"before_decision": 0, "after_decision": 0, "not_comparable": 0,
                   "no_estimate": 0, "no_decision_stamp": 0})
    for row in decision_rows:
        estimate = estimates.get((row["series_id"], row["episode_id"]))
        decided = row.get("decided_at")
        if estimate is None:
            out["no_estimate"] += 1
        elif not decided:
            out["no_decision_stamp"] += 1
        else:
            stamps = [estimate[name]["mono_ns"] for name in ("available_at", "computed_at", "delivered_at")
                      if estimate.get(name) and estimate[name]["clock"] == decided["clock"]]
            if not stamps:
                out["not_comparable"] += 1
            elif max(stamps) <= decided["mono_ns"]:
                out["before_decision"] += 1
            else:
                out["after_decision"] += 1
    return dict(out)


def writers(records: Iterable[Mapping[str, Any]]) -> dict[str, list[str]]:
    """Who wrote each kind of record (the stream's own statement, not a proof)."""
    found: dict[str, set] = {}
    for record in records:
        found.setdefault(record["kind"], set()).add(record["source"]["writer"])
    return {kind: sorted(names) for kind, names in sorted(found.items())}
