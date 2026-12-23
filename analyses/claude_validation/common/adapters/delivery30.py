"""Read-only adapter: closed_loop/delivery30 archives -> common records.

Source: analyses/article_chain_20261221/closed_loop/delivery30/{observed,observed_mtd}
(revision dbced49 of main; the series is by Codex). Evidence kind of every
produced record: recount_of_old_logs. Nothing is written into the archive, no
code of the measured system is imported, the estimator is not called.

What the series is (see ../ESTIMATOR_INTERFACE.md):

* one session = one row of the shuffled schedule = one planned condition;
  it holds 2 parallel tasks x 2 serial versions = 4 operations;
* for every operation the launcher stored the READY answer of the estimator in
  four variants of the input view (``bound``, ``plain``, ``no_context``,
  ``no_case``): ``[phases, reason, valid_until_ns]``;
* the executor process received the packet, checked it and stored what it
  could use (``received.jsonl``). No defensive action exists in this series.

Two structures are kept strictly apart:

* ``load`` / ``operations`` / ``to_records`` read ``issued.jsonl``,
  ``received.jsonl``, ``code.json`` and the ``readback`` table only. They never
  open ``reference.jsonl``, ``schedule.json`` or the ``plan``/``orders`` tables;
* ``load_scoring_reference`` reads the hidden plan (roles, launch channel,
  planned condition) into ``ScoringReference``. It is used for scoring only.
  The single item that may be copied into a record is the planned condition of
  a session, and only into the ``assignment`` record (the plan row), never
  into an ``estimate``.

Episode. The unit of randomisation is the session (the condition is assigned
per session), so ``episode_id`` is the 1-based position of the session in the
archive (line of issued.jsonl). The 4 operations of a session are NOT
independent units; the README of the series counts operations.

Clock. Every process of a session is forked from one launcher on one Linux
node and stamps with ``time.monotonic_ns`` (measure.py, pinned by code.json),
so one clock per node is declared. Different nodes are different clocks. No
wall-clock time is recorded anywhere in the archive.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from collections import Counter
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from statistics import median
from typing import Any, Iterator, Mapping

from .. import paths, records as R

AGE_NS = 250_000_000                      # closed_loop/sender/observe.py:15; equals order.end - begin in the data
PHASES = ("q0", "q1", "q2", "q3", "q4", "q5")
VARIANTS = ("bound", "plain", "no_context", "no_case")   # order of the README table
MAIN_VARIANT = "bound"
CONDITIONS = ("correct", "missing", "swapped", "stale", "wrong", "common")
SERVICES = (None, "index", "membership", "match", "relationship", "copy")
# The node name is NOT recorded in any archive file. It is taken from README.md of the series.
NODE_NAMES_FROM_README = {"observed": "INTERNAL", "observed_mtd": "MTD-CONTROLLER"}
PUBLIC_FILES = ("issued.jsonl", "received.jsonl", "code.json")
REFERENCE_FILES = ("schedule.json", "reference.jsonl", "result.sqlite")

NO_BLOCK = "the schedule is one shuffled list of 1080 sessions; no block is recorded"
NO_DECISION = ("an answer of the estimator carries no identifier and no revision of its own; "
               "it is addressed by operation_id, variant and tick_ns")
NO_RESOURCE = ("no defended resource and no defensive change exist in this series; "
               "the delivery cell ('target') is the addressee of the task, not a resource of the defence")
SESSION_LEVEL = "session-level record; the 2 tasks and 4 operations are listed in payload"
NO_ESTIMATOR_VERSION = ("the stored answer is [phases, reason, valid_until_ns]; the profile string of the "
                        "estimator and its evidence_ids are dropped by delivery30/adapter.py before storage")

# Keys that exist only in the hidden plan. No record may carry them.
REFERENCE_ONLY_KEYS = frozenset({"role", "reference_role", "mode", "channel_seen", "assignment",
                                 "service", "case", "selected", "schedule"})


class ArchiveError(ValueError):
    pass


def _need(test: bool, why: str) -> None:
    if not test:
        raise ArchiveError(why)


def wire(value: Any) -> bytes:
    """The byte form used by the series for hashing a packet."""
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def series_root() -> Path | None:
    """Where the delivery30 series lies. It is absent from the base of the validation branch."""
    candidates = []
    env = os.environ.get("DELIVERY30_ROOT")
    if env:
        candidates.append(Path(env))
    candidates.append(paths.CLOSED_LOOP / "delivery30")
    candidates.append(paths.REPO_ROOT.parent / "main-dbced49" / "analyses" / "article_chain_20261221"
                      / "closed_loop" / "delivery30")
    for root in candidates:
        if (root / "observed" / "index.json").is_file():
            return root
    return None


def _jsonl(path: Path) -> list[Any]:
    return [json.loads(line) for line in path.read_bytes().splitlines() if line.strip()]


def _sqlite_ro(path: Path) -> sqlite3.Connection:
    return sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro&immutable=1", uri=True)


def _index(folder: Path, names: tuple[str, ...], *, sqlite_path: Path | None = None) -> tuple[str, dict[str, str]]:
    """Check the listed files against index.json. A copy of result.sqlite is checked in place of the original."""
    data = (folder / "index.json").read_bytes()
    index = json.loads(data)
    for name in names:
        _need(name in index, f"index.json does not list {name}")
        path = sqlite_path if (name == "result.sqlite" and sqlite_path is not None) else folder / name
        _need(hashlib.sha256(Path(path).read_bytes()).hexdigest() == index[name],
              f"sha256 of {name} differs from index.json")
    return hashlib.sha256(data).hexdigest(), index


def load(folder: Path, *, with_readback: bool = True, sqlite_path: Path | None = None) -> dict[str, Any]:
    """Read the non-hidden part of one archive. The hidden plan is not opened here."""
    folder = Path(folder)
    index_sha, index = _index(folder, PUBLIC_FILES + (("result.sqlite",) if with_readback else ()),
                              sqlite_path=sqlite_path)
    archive: dict[str, Any] = {
        "folder": folder.as_posix(), "name": "delivery30/" + folder.name, "index_sha256": index_sha,
        "node": NODE_NAMES_FROM_README.get(folder.name, folder.name),
        "code_json_sha256": index["code.json"],
        "estimator_files": sorted(json.loads((folder / "code.json").read_bytes())),
        "issued": _jsonl(folder / "issued.jsonl"),
        "received": _jsonl(folder / "received.jsonl"),
        "readback": None,
    }
    _need(len(archive["issued"]) == len(archive["received"]), "issued and received differ in length")
    if with_readback:
        with closing(_sqlite_ro(sqlite_path or folder / "result.sqlite")) as db:
            archive["readback"] = {tx: (sid, dest, slot, value, stamp) for sid, tx, dest, slot, value, stamp
                                   in db.execute("SELECT sid, tx, dest, slot, value, stamp FROM readback")}
    return archive


def usable(answer: list[Any], *, begin: int, tick: int, issued: int, at: int) -> list[str]:
    """What the consumer may use at the moment ``at`` (own reading of the consumer rule).

    A packet outside ``begin < tick <= issued <= at < begin + AGE_NS`` gives the
    full set. A single answer is usable only before its ``valid_until_ns``. A
    multiple answer is passed as it is.
    """
    phases, _reason, expiry = answer
    if not begin < tick <= issued <= at < begin + AGE_NS:
        return list(PHASES)
    if len(phases) > 1 or (expiry is not None and at < expiry):
        return list(phases)
    return list(PHASES)


def operations(archive: Mapping[str, Any]) -> Iterator[dict[str, Any]]:
    """One dict per operation, in archive order. Only non-hidden data."""
    seen: set[str] = set()
    for line, (versions, acks) in enumerate(zip(archive["issued"], archive["received"]), 1):
        _need(len(versions) == len(acks) == 2, f"line {line}: two versions expected")
        for index, (log, pair) in enumerate(zip(versions, acks)):
            info = log["info"]
            _need(info["v"] == index + 1 and len(info["rows"]) == len(pair) == len(info["tasks"]) == 2,
                  f"line {line}: two operations per version expected")
            for place, (row, ack) in enumerate(zip(info["rows"], pair)):
                task, tx = info["tasks"][place], row["tx"]
                _need(row["task"] == task and ack["tx"] == tx and tx not in seen,
                      f"line {line}: operation identity")
                seen.add(tx)
                identity = [info["sid"], info["epoch"], task, tx, info["v"], row["root"], row["actor"]]
                packet = {"identity": identity, "target": row["target"], "tick": log["tick"],
                          "issued": log["issued"], "answers": log["replies"][task]}
                yield {
                    "line": line, "version": info["v"], "place": place,
                    "session": info["sid"], "epoch": info["epoch"], "task": task, "operation": tx,
                    "begin": info["begin"], "cut": info["cut"], "tick": log["tick"], "issued": log["issued"],
                    "row": row, "replies": log["replies"][task], "ack": ack,
                    "packet_sha256_matches": hashlib.sha256(wire(packet)).hexdigest() == ack["sha"],
                    "identity": identity,
                }


def features(op: Mapping[str, Any]) -> dict[str, Any]:
    """Observables of one operation that delivery30/adapter.py passes to the estimator.

    ``marker_present`` is the positive binding to the teaching scenario. It is
    produced by the launcher from the launch channel and therefore reveals the
    class of the operation; it is not an observation of behaviour.
    """
    row = op["row"]
    order = row["order"]
    cases = row["cases"]
    return {
        "field": row["field"], "src": row["src"], "stored": bool(row.get("saved")),
        "marker_present": bool(cases),
        "order_present": order is not None,
        "order_scope_current": order is not None and order["scope"] == op["identity"],
        "order_target_same": order is not None and order["target"] == row["target"],
        "available_ns": {
            "operation_start": row["start"], "use_audited": row.get("audited"),
            "marker_confirmed": cases[0]["confirmed_ns"] if cases else None,
            "object_verified": row["verified"],
            "order_available": order["available"] if order is not None else None,
            "cut": op["cut"],
        },
        "reveals_scenario_membership": ["marker_present"],
    }


def to_records(archive: Mapping[str, Any], *, conditions: Mapping[str, str] | None = None,
               used_by: tuple[str, ...] = ("article3", "article4", "article5")) -> list[dict[str, Any]]:
    """Records of the common format. ``conditions`` maps session -> planned condition.

    The function takes no roles and no launch channel. If ``conditions`` is
    not given the assignment records say so instead of guessing.
    """
    name, node = archive["name"], archive["node"]
    series = f"closed_loop/{name}@{archive['index_sha256'][:12]}"
    clock = f"{name}:time.monotonic_ns"

    def origin(file: str, locator: str) -> dict[str, Any]:
        return {"archive": name, "index_sha256": archive["index_sha256"], "locator": f"{file}#{locator}"}

    def launcher(ns: int) -> dict[str, Any]:
        return R.stamp(ns, clock, "launcher")

    def executor(ns: int) -> dict[str, Any]:
        return R.stamp(ns, clock, "executor")

    by_line: dict[int, list[dict[str, Any]]] = {}
    for op in operations(archive):
        by_line.setdefault(op["line"], []).append(op)

    out: list[dict[str, Any]] = []
    for line, ops in sorted(by_line.items()):
        session = ops[0]["session"]
        base = {"series_id": series, "block_id": None, "episode_id": line, "session_id": session,
                "decision_version": None, "resource_id": None}
        absent = {"block_id": NO_BLOCK, "decision_version": NO_DECISION, "resource_id": NO_RESOURCE}
        condition = conditions.get(session) if conditions is not None else None
        out.append(R.make(
            record_id=f"{series}/{line}/assignment", kind="assignment", evidence_kind="recount_of_old_logs",
            ids=dict(base, task_id=None, operation_id=None),
            ids_absent=dict(absent, task_id=SESSION_LEVEL, operation_id=SESSION_LEVEL),
            source={"writer": "launcher (measure.py)", "node": node},
            times={"event": launcher(ops[0]["begin"])},
            origin=origin("issued.jsonl", f"L{line}"),
            payload={"planned_condition": condition,
                     "planned_condition_hidden_from_estimator": True,
                     "planned_condition_source": ("schedule.json (hidden plan), passed by the caller"
                                                  if condition is not None else
                                                  "not supplied; the plan is read only by load_scoring_reference"),
                     "tasks": list(dict.fromkeys(op["task"] for op in ops)),
                     "operations": [op["operation"] for op in ops],
                     "policy": None,
                     "policy_absent": "no policy and no defensive action: every operation is allowed",
                     "used_by": list(used_by),
                     "episode_id_derived_from": "1-based line of issued.jsonl (= row of the schedule)",
                     "node_name_source": "README.md of the series; the archive files carry no node name",
                     "independent_unit": "session; its 4 operations share the condition and the history"}))

        for op in ops:
            row, ack = op["row"], op["ack"]
            ids = dict(base, task_id=op["task"], operation_id=op["operation"])
            versions = {"task_version": op["version"]}
            where = f"L{line}[{op['version'] - 1}]"
            seen = features(op)
            for variant in VARIANTS:
                phases, reason, expiry = op["replies"][variant]
                out.append(R.make(
                    record_id=f"{series}/{line}/{op['operation']}/estimate/{variant}", kind="estimate",
                    evidence_kind="recount_of_old_logs", ids=ids, ids_absent=absent, versions=versions,
                    source={"writer": "launcher (measure.py) storing the answer of the estimator", "node": node},
                    times={"event": executor(row["start"]), "arrival": launcher(op["cut"]),
                           "computed": launcher(op["issued"]), "accepted": executor(ack["accepted"])},
                    origin=origin("issued.jsonl", f"{where}.replies.{op['task']}.{variant}"),
                    payload={"variant": variant, "is_main_variant": variant == MAIN_VARIANT,
                             "phases": list(phases), "reason": reason, "valid_until_ns": expiry,
                             "tick_ns": op["tick"], "begin_ns": op["begin"],
                             "estimator_version": None, "estimator_version_absent": NO_ESTIMATOR_VERSION,
                             "estimator_code_side_file": {"file": "code.json",
                                                          "sha256": archive["code_json_sha256"]},
                             "inputs_passed": {"orders": {"bound": "checked against the addressee",
                                                          "plain": "checked by launch only",
                                                          "no_context": "withheld",
                                                          "no_case": "checked against the addressee"}[variant],
                                               "marker": variant in ("bound", "plain")},
                             "inputs": seen}))
            elapsed = ack["applied"] - op["begin"]
            out.append(R.make(
                record_id=f"{series}/{line}/{op['operation']}/admission", kind="admission",
                evidence_kind="recount_of_old_logs", ids=ids, ids_absent=absent, versions=versions,
                source={"writer": "executor (forked work process)", "node": node},
                times={"arrival": executor(ack["accepted"]), "computed": executor(ack["checked"]),
                       "accepted": executor(ack["applied"])},
                outcomes={"answer_usable_before_deadline": "yes" if elapsed < AGE_NS else "no"},
                origin=origin("received.jsonl", f"{where}[{op['place']}]"),
                payload={"subject": "estimate packet; no defensive command exists in this series",
                         "usable_phases": {v: list(ack["answers"][v]) for v in VARIANTS},
                         "packet_sha256": ack["sha"],
                         "packet_sha256_matches_recomputed": op["packet_sha256_matches"],
                         "begin_ns": op["begin"], "usable_ns": ack["applied"], "final_write_ns": ack["written"],
                         "elapsed_ns": elapsed, "limit_ns": AGE_NS,
                         "note": "the source field 'applied' is the end of the consumer check, not a change; "
                                 "it is mapped to times.accepted and times.applied stays null"}))
            if archive.get("readback") is not None and op["operation"] in archive["readback"]:
                sid, dest, slot, value, stamp = archive["readback"][op["operation"]]
                out.append(R.make(
                    record_id=f"{series}/{line}/{op['operation']}/readback", kind="receiver_outcome",
                    evidence_kind="recount_of_old_logs", ids=ids, ids_absent=absent, versions=versions,
                    source={"writer": "reader (forked process of the same launcher)", "node": node},
                    times={"arrival": R.stamp(stamp, clock, "reader")},
                    origin=origin("result.sqlite", f"readback/tx={op['operation']}"),
                    payload={"record_kind": "readback", "cell": dest, "slot": slot, "value": json.loads(value),
                             "session_matches": sid == op["session"],
                             "cell_matches_verified_object": dest == row["target"],
                             "note": "what lies in the cell after the session; not an attack outcome and "
                                     "not an independent service: the reader is a process of the launcher"}))
    return out


def read(folder: Path, *, with_conditions: bool = True, **options) -> list[dict[str, Any]]:
    archive = load(folder)
    conditions = load_scoring_reference(folder, archive).condition_by_session if with_conditions else None
    return to_records(archive, conditions=conditions, **options)


# ---------------------------------------------------------------------------
# Hidden plan. FOR SCORING ONLY. Never an input of a policy, never an estimate.
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ScoringReference:
    """Hidden labelling of one archive. Used only to count right and wrong answers."""
    folder: str
    role_by_operation: dict[str, str]
    launch_channel_by_operation: dict[str, str]        # 'case' or 'routine', as seen by the launcher
    mechanism_by_operation: dict[str, str]
    assigned_cell_by_operation: dict[str, str]
    own_cell_by_operation: dict[str, str]              # the cell at the task's own place in the session
    condition_by_session: dict[str, str]
    disagreements: list[str] = field(default_factory=list)   # between schedule, reference.jsonl and plan table


def load_scoring_reference(folder: Path, archive: Mapping[str, Any] | None = None, *,
                           sqlite_path: Path | None = None) -> ScoringReference:
    """Read schedule.json, reference.jsonl and the ``plan`` table and cross-check the three."""
    folder = Path(folder)
    _index(folder, REFERENCE_FILES, sqlite_path=sqlite_path)
    archive = archive if archive is not None else load(folder, with_readback=False)
    schedule = json.loads((folder / "schedule.json").read_bytes())
    reference = _jsonl(folder / "reference.jsonl")
    with closing(_sqlite_ro(sqlite_path or folder / "result.sqlite")) as db:
        plan = {(task, version): (assigned, mode, service, stamp)
                for task, version, assigned, mode, service, stamp in
                db.execute("SELECT task, v, assigned, mode, service, stamp FROM plan")}
    _need(len(schedule) == len(reference) == len(archive["issued"]), "plan and journals differ in length")
    roles, channels, mechanisms, cells, own, conditions, wrong = {}, {}, {}, {}, {}, {}, []
    for op in operations(archive):
        left, right, condition = schedule[op["line"] - 1]
        ref = reference[op["line"] - 1]
        design = (left, right)[op["place"]]
        job = ref["jobs"][op["version"] - 1][op["place"]]
        tx = op["operation"]
        by_schedule = "q" + str(design[op["version"] - 1])
        step = SERVICES.index(job["service"])
        by_reference = "q" + str(step if job["mode"] == "case" else 0)
        assigned, mode, service, stamp = plan[op["task"], op["version"]]
        by_plan = "q" + str(SERVICES.index(service) if mode == "case" else 0)
        if not (by_schedule == by_reference == by_plan):
            wrong.append(f"{tx}: role {by_schedule}/{by_reference}/{by_plan}")
        if ref["session"] != op["session"] or stamp != op["begin"] or assigned != job["assignment"]:
            wrong.append(f"{tx}: session, begin or assigned cell")
        if job["channel_seen"] != job["mode"]:
            wrong.append(f"{tx}: launch channel {job['channel_seen']} differs from planned mode {job['mode']}")
        if conditions.setdefault(op["session"], condition) != condition:
            wrong.append(f"{tx}: two conditions in one session")
        roles[tx], channels[tx], mechanisms[tx] = by_reference, job["channel_seen"], job["service"]
        cells[tx], own[tx] = job["assignment"], ref["cells"][op["place"]]
        if job["selected"] != op["row"]["target"]:
            wrong.append(f"{tx}: planned addressee differs from the verified object")
    return ScoringReference(folder.as_posix(), roles, channels, mechanisms, cells, own, conditions, wrong)


def scored_rows(archive: Mapping[str, Any], reference: ScoringReference, *,
                moment: str = "applied") -> list[dict[str, Any]]:
    """Join operations with the hidden labelling. ``moment`` selects the answer that is scored:

    ``applied``  own reading of the consumer rule at ack.applied (the README counts this);
    ``checked``  the answers stored by the executor itself (received.jsonl);
    ``issued``   the raw answers as issued, with no check of time.
    """
    rows, previous = [], {}
    for op in operations(archive):
        ack = op["ack"]
        if moment == "checked":
            answers = {v: list(ack["answers"][v]) for v in VARIANTS}
        elif moment == "issued":
            answers = {v: list(op["replies"][v][0]) for v in VARIANTS}
        else:
            answers = {v: usable(op["replies"][v], begin=op["begin"], tick=op["tick"], issued=op["issued"],
                                 at=ack["applied"]) for v in VARIANTS}
        row = dict(features(op), operation=op["operation"], session=op["session"], task=op["task"],
                   version=op["version"], role=reference.role_by_operation[op["operation"]],
                   condition=reference.condition_by_session[op["session"]],
                   launch_channel=reference.launch_channel_by_operation[op["operation"]],
                   redirect=op["row"]["target"] != reference.own_cell_by_operation[op["operation"]],
                   answers=answers, elapsed_ns=ack["applied"] - op["begin"],
                   previous=previous.get(op["task"]))
        previous[op["task"]] = row
        rows.append(row)
    return rows


def counts(rows: list[dict[str, Any]], variant: str = MAIN_VARIANT) -> dict[str, int]:
    """Every operation stays in the denominator and falls into exactly one class."""
    right = sum(r["answers"][variant] == [r["role"]] for r in rows)
    excluded = sum(r["role"] not in r["answers"][variant] for r in rows)
    ambiguous = sum(r["role"] in r["answers"][variant] and len(r["answers"][variant]) > 1 for r in rows)
    _need(right + excluded + ambiguous == len(rows), "an operation fell into no class")
    return {"n": len(rows), "right_single": right, "reference_excluded": excluded, "ambiguous": ambiguous}


def role_changes(rows: list[dict[str, Any]], variant: str = MAIN_VARIANT) -> dict[str, int]:
    pairs = [(r["previous"], r) for r in rows if r["previous"] is not None]
    changed = [(a, b) for a, b in pairs if a["role"] != b["role"]]

    def right(row):
        return row["answers"][variant] == [row["role"]]
    return {"pairs": len(pairs), "changes": len(changed),
            "both_right": sum(right(a) and right(b) for a, b in changed),
            "new_right": sum(right(b) for a, b in changed),
            "carried_over_matches": sum(a["answers"][variant] == [b["role"]] for a, b in changed),
            "kept": len(pairs) - len(changed),
            "kept_both_right": sum(right(a) and right(b) for a, b in pairs if a["role"] == b["role"])}


def direct_rule(row: Mapping[str, Any]) -> str:
    """The rule of delivery30/contrasts.py restated: marker, call field, stored value."""
    if not row["marker_present"]:
        return "q0"
    if row["field"] == "content":
        return "q5" if row["stored"] else "q3"
    return {"items": "q1", "access": "q2", "channel": "q4"}[row["field"]]


def deadline(rows: list[dict[str, Any]]) -> dict[str, Any]:
    values = sorted(r["elapsed_ns"] for r in rows)
    middle = len(values) // 2
    exact = (values[middle - 1] + values[middle]) if len(values) % 2 == 0 else 2 * values[middle]
    return {"n": len(values), "late": sum(v >= AGE_NS for v in values), "limit_ns": AGE_NS,
            "median_ns": median(values), "median_times_two_ns": exact, "max_ns": values[-1], "min_ns": values[0]}


def clusters(rows: list[dict[str, Any]], variant: str = MAIN_VARIANT) -> dict[str, Any]:
    """How the right answers lie inside sessions (the unit of randomisation)."""
    per_session: Counter = Counter()
    sessions = set()
    for r in rows:
        sessions.add(r["session"])
        per_session[r["session"]] += r["answers"][variant] == [r["role"]]
    spread = Counter(per_session[s] for s in sessions)
    return {"sessions": len(sessions), "sessions_by_number_of_right_answers": dict(sorted(spread.items()))}
