"""Messages 'open' (coordinator -> recipient) and 'block' (coordinator -> load meter), version 2.

PROVISIONAL FORMAT ("stand-v2-provisional"): it follows the scheme of Codex's message 25 and will
be replaced by the coordinator format of the joint series once Codex sends it.  Only this module
and the coordinator would change; the recipient, the meter and the recount rules would not.

Scheme
* The two sides of one execution are linked only by (run_id, block); one operation by
  (run_id, block, session, task, operation).
* run_id, block, session, task, operation and request_id are opaque, non-empty strings, unique
  within one execution (checked by evaluate_v2 against the coordinator's declaration).
* operation_type (the kind of operation, here "deliver-3-parts") is a separate field.
* Side, reference role, condition, block number and plan order are never sent to the recipient
  or the meter; the link between compared executions stays in the coordinator's closed table
  (its own journal).  A message carrying any of the FORBIDDEN fields is refused.

open  = {"type": "open", "format", "run_id", "block", "session", "task", "operation",
         "operation_type", "lease"}
block = {"type": "block", "format", "run_id", "block", "period_ms", "duration_ms",
         "tasks": [{"session", "task", "operation", "operation_type",
                    "planned": [{"request_id", "slot"} x4]}]}
'lease' is a stand-only field used to model the 410 refusal and the renewal.
"""
from __future__ import annotations

FORMAT = "stand-v2-provisional"
TASK_IDS = ("run_id", "block", "session", "task", "operation")
FORBIDDEN = frozenset({"side", "role_in_pair", "reference", "condition", "block_number", "block_no",
                       "plan_order", "order", "control", "expected", "label"})
PLANNED_PER_TASK = 4


def _opaque(v) -> bool:
    return isinstance(v, str) and v.strip() != "" and v == v.strip()


def _forbidden(obj) -> list[str]:
    found = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in FORBIDDEN:
                found.append(k)
            found += _forbidden(v)
    elif isinstance(obj, list):
        for v in obj:
            found += _forbidden(v)
    return found


def check_open(msg: dict) -> str | None:
    """None if msg is a valid 'open', else the reason of refusal."""
    if msg.get("format") != FORMAT:
        return "format"
    bad = _forbidden(msg)
    if bad:
        return "forbidden field " + ",".join(sorted(set(bad)))
    for k in TASK_IDS + ("operation_type",):
        if not _opaque(msg.get(k)):
            return f"identifier {k} missing or empty"
    if not _opaque(msg.get("lease")):
        return "lease"
    return None


def check_block(msg: dict) -> str | None:
    if msg.get("format") != FORMAT:
        return "format"
    bad = _forbidden(msg)
    if bad:
        return "forbidden field " + ",".join(sorted(set(bad)))
    for k in ("run_id", "block"):
        if not _opaque(msg.get(k)):
            return f"identifier {k} missing or empty"
    for k in ("period_ms", "duration_ms"):
        if not isinstance(msg.get(k), int) or msg[k] <= 0:
            return k
    tasks = msg.get("tasks")
    if not isinstance(tasks, list) or not tasks:
        return "tasks"
    seen = set()
    for t in tasks:
        for k in ("session", "task", "operation", "operation_type"):
            if not _opaque(t.get(k)):
                return f"identifier {k} missing or empty"
        pl = t.get("planned")
        if not isinstance(pl, list) or len(pl) != PLANNED_PER_TASK:
            return "planned requests: exactly four per task"
        for p in pl:
            if not _opaque(p.get("request_id")) or not isinstance(p.get("slot"), int) or p["slot"] < 1:
                return "planned request"
            if p["request_id"] in seen:
                return "duplicate planned request_id"
            seen.add(p["request_id"])
        if len({p["slot"] for p in pl}) != PLANNED_PER_TASK:
            return "planned slots must differ"
    if len({t["task"] for t in tasks}) != len(tasks):
        return "duplicate task"
    return None


def make_open(ids: dict, operation_type: str, lease: str) -> dict:
    return {"type": "open", "format": FORMAT, **{k: ids[k] for k in TASK_IDS},
            "operation_type": operation_type, "lease": lease}


def make_block(run_id: str, block: str, tasks: list[dict], period_ms: int, duration_ms: int) -> dict:
    return {"type": "block", "format": FORMAT, "run_id": run_id, "block": block,
            "period_ms": int(period_ms), "duration_ms": int(duration_ms),
            "tasks": [{"session": t["session"], "task": t["task"], "operation": t["operation"],
                       "operation_type": t["operation_type"],
                       "planned": [{"request_id": p["request_id"], "slot": int(p["slot"])} for p in t["planned"]]}
                      for t in tasks]}
