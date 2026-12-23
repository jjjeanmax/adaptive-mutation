"""Messages 'block' (coordinator -> load meter) and 'open' (coordinator -> recipient), version 3.

The format is the exchange format of Codex's wire56.py (message 26, revision 0d19bf8): one JSON
object per line, UTF-8, LF.

block = {"type": "block", "run_id", "block", "duration_ms",
         "tasks": [{"session", "task", "operation", "operation_type", "request_ids": [4 ids]}]}
open  = {"type": "open", "run_id", "block", "session", "task", "operation", "operation_type", "lease"}

* The key sets are exact: a message with a missing or an additional key is refused (so a side,
  reference role, condition, block number or plan order can never reach the meter or the
  recipient).
* Identifiers (run_id, block, session, task, operation, request_ids, lease) are opaque: 32
  lowercase hexadecimal characters (uuid4().hex), all different within one block declaration.
* duration_ms is an int (not bool) and must equal the load window of the node's mode
  (stand_common_v3.MODES).  operation_type is a non-empty string, common to the tasks.
* request_ids lists the four planned background requests of a task in their planned order 1..4.
  INTERNAL ADAPTER RULE (this stand only): planned order k is sent in meter slot
  PLANNED_SLOTS[k-1] = 3, 10, 17, 24, i.e. 200, 900, 1600 and 2300 ms after block_open.  The map
  is recorded by the meter (start record and block_open) and by the coordinator (declare_mode).
  Every other background request has its own key "<task>:<slot as three digits>", which can never
  equal a 32-hex identifier.
* The order of the two opens is chosen by the coordinator independently of the assignment of the
  tasks; the recipient sees one opaque task at a time.
"""
from __future__ import annotations

import re

import stand_common_v3 as sc

BLOCK_KEYS = frozenset({"type", "run_id", "block", "tasks", "duration_ms"})
TASK_KEYS = frozenset({"session", "task", "operation", "operation_type", "request_ids"})
OPEN_KEYS = frozenset({"type", "run_id", "block", "session", "task", "operation", "operation_type", "lease"})
TASK_IDS = ("run_id", "block", "session", "task", "operation")
PLANNED_PER_TASK = 4
_HEX32 = re.compile(r"[0-9a-f]{32}")


def opaque(v) -> bool:
    return type(v) is str and _HEX32.fullmatch(v) is not None


def _optype(v) -> bool:
    return type(v) is str and v != "" and v == v.strip()


def check_block(msg, window_ms: int | None = None) -> str | None:
    """None if msg is a valid 'block' (for a node whose mode window is window_ms), else the reason."""
    if type(msg) is not dict or set(msg) != BLOCK_KEYS or msg.get("type") != "block":
        return "block keys"
    if type(msg["duration_ms"]) is not int or msg["duration_ms"] <= 0:
        return "duration_ms"
    if window_ms is not None and msg["duration_ms"] != window_ms:
        return f"duration_ms differs from the mode window {window_ms}"
    tasks = msg["tasks"]
    if type(tasks) is not list or not tasks:
        return "tasks"
    ids = [msg["run_id"], msg["block"]]
    types = set()
    for t in tasks:
        if type(t) is not dict or set(t) != TASK_KEYS:
            return "task keys"
        if not _optype(t["operation_type"]):
            return "operation_type"
        types.add(t["operation_type"])
        rq = t["request_ids"]
        if type(rq) is not list or len(rq) != PLANNED_PER_TASK:
            return "request_ids: exactly four per task"
        ids += [t["session"], t["task"], t["operation"]] + rq
    if len(types) != 1:
        return "operation_type differs between tasks"
    if not all(map(opaque, ids)):
        return "identifier is not 32 lowercase hex"
    if len(ids) != len(set(ids)):
        return "identifier repeated"
    return None


def check_open(msg) -> str | None:
    """None if msg is a valid 'open', else the reason of refusal."""
    if type(msg) is not dict or set(msg) != OPEN_KEYS or msg.get("type") != "open":
        return "open keys"
    if not _optype(msg["operation_type"]):
        return "operation_type"
    ids = [msg[k] for k in TASK_IDS] + [msg["lease"]]
    if not all(map(opaque, ids)):
        return "identifier is not 32 lowercase hex"
    if len(ids) != len(set(ids)):
        return "identifier repeated"
    return None


def check_exchange(block, opens, window_ms: int, operation_type: str | None = None) -> str | None:
    """The whole exchange of one block (the conditions of wire56.check): a valid block with two
    tasks, one valid open per task in any order, the same run and block, the same task coordinates, every
    identifier (including the leases) different."""
    why = check_block(block, window_ms)
    if why:
        return why
    if len(block["tasks"]) != 2 or type(opens) is not list or len(opens) != 2:
        return "two tasks and one open per task"
    keys = ("session", "task", "operation", "operation_type")
    claims = [{k: t[k] for k in keys} for t in block["tasks"]]
    if operation_type is not None and any(c["operation_type"] != operation_type for c in claims):
        return "operation_type"
    ids = [block["run_id"], block["block"]] + [x for t in block["tasks"]
                                               for x in [t["session"], t["task"], t["operation"]] + t["request_ids"]]
    for m in opens:
        why = check_open(m)
        if why:
            return why
        if m["run_id"] != block["run_id"] or m["block"] != block["block"]:
            return "open of another run or block"
        claim = {k: m[k] for k in keys}
        if claim not in claims:
            return "open does not match a declared task"
        claims.remove(claim)
        ids.append(m["lease"])
    if len(ids) != len(set(ids)):
        return "identifier repeated"
    return None


def make_block(run_id: str, block: str, tasks: list[dict], duration_ms: int) -> dict:
    """tasks: dicts with session, task, operation, operation_type, request_ids (planned order)."""
    return {"type": "block", "run_id": run_id, "block": block,
            "tasks": [{"session": t["session"], "task": t["task"], "operation": t["operation"],
                       "operation_type": t["operation_type"], "request_ids": list(t["request_ids"])}
                      for t in tasks],
            "duration_ms": int(duration_ms)}


def make_open(ids: dict, operation_type: str, lease: str) -> dict:
    return {"type": "open", **{k: ids[k] for k in TASK_IDS}, "operation_type": operation_type, "lease": lease}


def planned_slot(order: int) -> int:
    """Internal adapter rule: planned order 1..4 -> meter slot."""
    return sc.PLANNED_SLOTS[order - 1]


def unplanned_key(task: str, slot: int) -> str:
    return f"{task}:{slot:03d}"


def window_slots(duration_ms: int, period_ms: int) -> int:
    """Number of slots whose scheduled send lies in [block_open, block_open + duration)."""
    return -(-int(duration_ms) // int(period_ms))
