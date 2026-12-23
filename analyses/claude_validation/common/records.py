"""Common record format for articles 3-5 and its checks. Standard library only.

One record is one JSON object written by exactly one link of the loop. The
format is described in RECORD_FORMAT.md; this module is its executable form.

Three rules are enforced rather than merely documented:

* identifiers are immutable: once an operation is bound to a task, a session,
  an episode, a block and a series, no later record may bind it differently;
* time stamps of different clocks are never compared;
* an outcome has three values, and "no" for an absence-type outcome (the goal
  was NOT reached) is accepted only with complete coverage of the journal.
  A missing journal fragment yields "unknown", never "no".
"""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from typing import Any, Iterable, Iterator, Mapping

SCHEMA = "claude_validation.record/1"

ID_FIELDS = ("series_id", "block_id", "episode_id", "session_id", "task_id",
             "operation_id", "decision_version", "resource_id")
# Version counters that may change during an episode. They are data, not identity.
VERSION_FIELDS = ("task_version", "resource_version")

TIME_FIELDS = ("event", "arrival", "computed", "accepted", "applied", "confirmed")

KINDS = (
    "assignment",            # the plan row of an episode (who was assigned what)
    "estimate",              # a ready estimate received from the estimator (read-only use)
    "choice",                # the action proposed by a policy
    "constraint_check",      # quality/SLA admission before execution
    "admission",             # the final admission at the executor
    "apply",                 # the change itself as recorded by the executor/service
    "confirmation",          # the acknowledgement as received by the coordinator
    "service_observation",   # the service's own view that the change took effect
    "client_observation",    # what an ordinary client saw
    "receiver_outcome",      # the separate receiver's record of the final outcome
    "benign_task",           # the separate journal of the ordinary task
    "fault_injection",       # what the fault proxy did, by plan
    "episode_outcome",       # derived three-valued outcomes of one episode
)

EVIDENCE_KINDS = ("new_measurement", "recount_of_old_logs", "model")
OUTCOME_VALUES = ("yes", "no", "unknown")
# Outcomes for which "no" asserts that something did NOT happen during the
# whole horizon. They need complete coverage.
ABSENCE_OUTCOMES = ("goal_reached", "stale_decision_applied", "double_application",
                    "change_applied")


class RecordError(ValueError):
    pass


def _is_id(value: Any) -> bool:
    return (isinstance(value, str) and value != "") or (type(value) is int and value >= 0)


def validate(record: Mapping[str, Any]) -> list[str]:
    """Return the list of violations of one record (empty list: the record is valid)."""
    errors: list[str] = []
    if not isinstance(record, Mapping):
        return ["record is not an object"]
    if record.get("schema") != SCHEMA:
        errors.append("schema must be " + SCHEMA)
    if not isinstance(record.get("record_id"), str) or not record.get("record_id"):
        errors.append("record_id must be a non-empty string")
    if record.get("kind") not in KINDS:
        errors.append("unknown kind")
    if record.get("evidence_kind") not in EVIDENCE_KINDS:
        errors.append("evidence_kind must be one of " + ", ".join(EVIDENCE_KINDS))

    ids = record.get("ids")
    absent = record.get("ids_absent", {})
    if not isinstance(ids, Mapping) or set(ids) != set(ID_FIELDS):
        errors.append("ids must contain exactly: " + ", ".join(ID_FIELDS))
    elif not isinstance(absent, Mapping):
        errors.append("ids_absent must be an object")
    else:
        for name in ID_FIELDS:
            value = ids[name]
            if value is None:
                if not isinstance(absent.get(name), str) or not absent.get(name):
                    errors.append(f"ids.{name} is null without a reason in ids_absent")
            elif not _is_id(value):
                errors.append(f"ids.{name} must be a non-empty string or a non-negative integer")
            elif name in absent:
                errors.append(f"ids.{name} is present and also listed in ids_absent")
        if ids.get("series_id") is None:
            errors.append("series_id is mandatory")

    versions = record.get("versions", {})
    if not isinstance(versions, Mapping) or any(k not in VERSION_FIELDS for k in versions):
        errors.append("versions may contain only: " + ", ".join(VERSION_FIELDS))
    elif any(v is not None and (type(v) is not int or v < 0) for v in versions.values()):
        errors.append("versions must be non-negative integers or null")

    source = record.get("source")
    if (not isinstance(source, Mapping) or not isinstance(source.get("writer"), str)
            or not source.get("writer") or not isinstance(source.get("node"), str)
            or not source.get("node")):
        errors.append("source.writer and source.node are mandatory (who recorded, and where)")

    times = record.get("times")
    if not isinstance(times, Mapping) or set(times) != set(TIME_FIELDS):
        errors.append("times must contain exactly: " + ", ".join(TIME_FIELDS))
    else:
        for name in TIME_FIELDS:
            stamp = times[name]
            if stamp is None:
                continue
            if not isinstance(stamp, Mapping):
                errors.append(f"times.{name} must be an object or null")
                continue
            if type(stamp.get("mono_ns")) is not int or stamp["mono_ns"] < 0:
                errors.append(f"times.{name}.mono_ns must be a non-negative integer")
            if not isinstance(stamp.get("clock"), str) or not stamp.get("clock"):
                errors.append(f"times.{name}.clock must name the node and the clock")
            if not isinstance(stamp.get("recorded_by"), str) or not stamp.get("recorded_by"):
                errors.append(f"times.{name}.recorded_by must name the writer of this stamp")
            wall = stamp.get("wall_utc")
            if wall is not None and not isinstance(wall, str):
                errors.append(f"times.{name}.wall_utc must be an ISO-8601 string or null")
        errors.extend(order_violations(times))

    if record.get("evidence_kind") == "recount_of_old_logs":
        origin = record.get("origin")
        if (not isinstance(origin, Mapping) or not origin.get("archive")
                or not origin.get("locator")):
            errors.append("a recounted record needs origin.archive and origin.locator")

    outcomes = record.get("outcomes", {})
    coverage = record.get("coverage")
    if not isinstance(outcomes, Mapping):
        errors.append("outcomes must be an object")
    else:
        for name, value in outcomes.items():
            if value not in OUTCOME_VALUES:
                errors.append(f"outcomes.{name} must be yes, no or unknown")
            elif value == "no" and name in ABSENCE_OUTCOMES and not coverage_complete(coverage):
                errors.append(f"outcomes.{name} = no without complete coverage; "
                              "a missing journal fragment does not prove absence")
    if not isinstance(record.get("payload", {}), Mapping):
        errors.append("payload must be an object")
    return errors


def coverage_complete(coverage: Any) -> bool:
    """Complete means: every expected journal slot is present and no gap is declared."""
    return (isinstance(coverage, Mapping)
            and type(coverage.get("expected")) is int and coverage["expected"] > 0
            and type(coverage.get("present")) is int
            and coverage["present"] == coverage["expected"]
            and coverage.get("gaps") == 0)


def order_violations(times: Mapping[str, Any]) -> list[str]:
    """Order is checked only between stamps taken on one and the same clock."""
    errors = []
    known = [(name, times[name]) for name in TIME_FIELDS if isinstance(times.get(name), Mapping)]
    for index, (first_name, first) in enumerate(known):
        for second_name, second in known[index + 1:]:
            if (first.get("clock") == second.get("clock")
                    and type(first.get("mono_ns")) is int and type(second.get("mono_ns")) is int
                    and first["mono_ns"] > second["mono_ns"]):
                errors.append(f"times.{first_name} is later than times.{second_name} on clock {first['clock']}")
    return errors


def interval_ns(record: Mapping[str, Any], start: str, end: str) -> int | None:
    """Duration between two stamps, or None if either is missing or the clocks differ."""
    a, b = record["times"].get(start), record["times"].get(end)
    if not a or not b or a["clock"] != b["clock"]:
        return None
    return b["mono_ns"] - a["mono_ns"]


def absence_outcome(positive_seen: bool, coverage: Mapping[str, Any] | None) -> str:
    """Three-valued reading of 'did X happen during the horizon?'.

    A positive observation is enough for "yes". "no" needs complete coverage.
    Everything else is "unknown".
    """
    if positive_seen:
        return "yes"
    return "no" if coverage_complete(coverage) else "unknown"


def validate_stream(records: Iterable[Mapping[str, Any]]) -> list[str]:
    """Checks across records: unique record_id and immutable identifier bindings."""
    errors: list[str] = []
    seen: set[str] = set()
    chain = ("operation_id", "task_id", "session_id", "episode_id", "block_id", "series_id")
    bindings: dict[tuple[str, Any, Any], dict[str, Any]] = {}
    for position, record in enumerate(records):
        for error in validate(record):
            errors.append(f"record {position}: {error}")
        record_id = record.get("record_id")
        if record_id in seen:
            errors.append(f"record {position}: duplicate record_id {record_id}")
        seen.add(record_id)
        ids = record.get("ids")
        if not isinstance(ids, Mapping):
            continue
        series = ids.get("series_id")
        for index, name in enumerate(chain[:-1]):
            value = ids.get(name)
            if value is None:
                continue
            bound = bindings.setdefault((name, series, value), {})
            for parent in chain[index + 1:]:
                parent_value = ids.get(parent)
                if parent_value is None:
                    continue
                if bound.setdefault(parent, parent_value) != parent_value:
                    errors.append(f"record {position}: {name}={value} is bound to two different {parent}")
    return errors


def summarise(records: Iterable[Mapping[str, Any]], outcome: str) -> dict[str, int]:
    """Count one outcome over ALL assigned episodes of the stream.

    The denominator is the number of 'assignment' records. An assigned episode
    with no 'episode_outcome' record, or without this outcome, counts as unknown.
    """
    assigned: set[tuple[Any, Any]] = set()
    values: dict[tuple[Any, Any], str] = {}
    for record in records:
        key = (record["ids"]["series_id"], record["ids"]["episode_id"])
        if record["kind"] == "assignment":
            assigned.add(key)
        elif record["kind"] == "episode_outcome" and outcome in record.get("outcomes", {}):
            if key in values and values[key] != record["outcomes"][outcome]:
                values[key] = "unknown"          # contradictory records are not resolved silently
            else:
                values[key] = record["outcomes"][outcome]
    counts = Counter(values.get(key, "unknown") for key in assigned)
    return {"assigned": len(assigned), "yes": counts["yes"], "no": counts["no"],
            "unknown": counts["unknown"],
            "outcome_records_without_assignment": len(set(values) - assigned)}


def independent_units(records: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Number of independent episodes, counted once however many articles reuse them."""
    episodes: dict[tuple[Any, Any], set[str]] = defaultdict(set)
    for record in records:
        if record["kind"] != "assignment":
            continue
        key = (record["ids"]["series_id"], record["ids"]["episode_id"])
        episodes[key].update(record.get("payload", {}).get("used_by", []))
    per_article = Counter(article for users in episodes.values() for article in users)
    return {"independent_episodes": len(episodes), "episodes_per_article": dict(sorted(per_article.items())),
            "sum_over_articles_is_not_a_sample_size": sum(per_article.values())}


def stamp(mono_ns: int, clock: str, recorded_by: str, wall_utc: str | None = None) -> dict[str, Any]:
    return {"mono_ns": mono_ns, "clock": clock, "recorded_by": recorded_by, "wall_utc": wall_utc}


def make(*, record_id: str, kind: str, evidence_kind: str, ids: Mapping[str, Any],
         ids_absent: Mapping[str, str] | None = None, source: Mapping[str, str],
         times: Mapping[str, Any] | None = None, versions: Mapping[str, Any] | None = None,
         outcomes: Mapping[str, str] | None = None, coverage: Mapping[str, Any] | None = None,
         origin: Mapping[str, Any] | None = None, payload: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Build a record with every identifier and time field present (possibly null)."""
    record: dict[str, Any] = {
        "schema": SCHEMA, "record_id": record_id, "kind": kind, "evidence_kind": evidence_kind,
        "ids": {name: ids.get(name) for name in ID_FIELDS},
        "ids_absent": dict(ids_absent or {}),
        "versions": dict(versions or {}),
        "source": dict(source),
        "times": {name: (times or {}).get(name) for name in TIME_FIELDS},
        "outcomes": dict(outcomes or {}),
        "payload": dict(payload or {}),
    }
    if coverage is not None:
        record["coverage"] = dict(coverage)
    if origin is not None:
        record["origin"] = dict(origin)
    return record


def dumps(record: Mapping[str, Any]) -> str:
    return json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def read_jsonl(path) -> Iterator[dict[str, Any]]:
    with open(path, encoding="utf-8") as stream:
        for line in stream:
            if line.strip():
                yield json.loads(line)
