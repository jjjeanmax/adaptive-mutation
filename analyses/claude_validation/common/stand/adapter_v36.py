"""Messages 'block' and 'open' of version 3.6 (Codex message 69, item 2): the key sets of version 3.4 (adapter_v3,
the wire56 form) with one changed identifier rule.

Version 3.4 refuses any repeated identifier in a block ("identifier repeated").  Version 3.6 allows the two tasks of
a block to share their session, and only that:

* a session may repeat inside one block when every (session, task) pair is unique;
* task, operation, request_ids, run_id, block and the leases stay unique; a repeat is refused with its reason
  ("task repeated", "operation repeated", "request_id repeated", "session/task pair repeated");
* the value of a session may not equal any other identifier of the block ("identifier repeated").

A session shared by two blocks is refused by the recount (evaluate_v36._v36_identifier_use); one block message
cannot show it.  Everything else (exact key sets, 32-hex identifiers, duration of the mode, one operation_type, four
planned request_ids per task) is checked by the functions of adapter_v3, called unchanged.  This module does not
change adapter_v3; as_v36.py replaces adapter_v3.check_block and adapter_v3.check_exchange by the functions below in
the memory of a version-3.6 process only.
"""
from __future__ import annotations

from collections import Counter

import adapter_v3 as ad

FORMAT_V36 = "stand-v3.6"
# the functions of version 3.4, kept before any replacement (a function of 3.6 carries the original as _v34)
_check_block_v34 = getattr(ad.check_block, "_v34", ad.check_block)
_check_open_v34 = ad.check_open


def identifier_problem(run_id, block, tasks, leases=()) -> str | None:
    """None if the identifiers of one block follow the rule of 3.6, else the reason.

    The check 'session/task pair repeated' is a safety net and is shadowed by the task check before it: a repeated
    (session, task) pair always repeats its task, which is refused first as 'task repeated'."""
    for f in ("task", "operation"):
        c = Counter(t[f] for t in tasks)
        if any(n > 1 for n in c.values()):
            return f"{f} repeated"
    rq = Counter(x for t in tasks for x in t["request_ids"])
    if any(n > 1 for n in rq.values()):
        return "request_id repeated"
    pairs = Counter((t["session"], t["task"]) for t in tasks)
    if any(n > 1 for n in pairs.values()):
        return "session/task pair repeated"
    sessions = sorted({t["session"] for t in tasks})
    ids = [run_id, block] + sessions + [x for t in tasks for x in [t["task"], t["operation"]] + list(t["request_ids"])]
    ids += list(leases)
    if len(ids) != len(set(ids)):
        return "identifier repeated"
    return None


def check_block(msg, window_ms: int | None = None) -> str | None:
    """Version 3.6: None if msg is a valid 'block', else the reason of refusal."""
    why = _check_block_v34(msg, window_ms)
    if why != "identifier repeated":
        return why
    return identifier_problem(msg["run_id"], msg["block"], msg["tasks"])


def check_exchange(block, opens, window_ms: int, operation_type: str | None = None) -> str | None:
    """Version 3.6: the conditions of adapter_v3.check_exchange with the identifier rule of 3.6 (leases included)."""
    why = check_block(block, window_ms)
    if why:
        return why
    if len(block["tasks"]) != 2 or type(opens) is not list or len(opens) != 2:
        return "two tasks and one open per task"
    keys = ("session", "task", "operation", "operation_type")
    claims = [{k: t[k] for k in keys} for t in block["tasks"]]
    if operation_type is not None and any(c["operation_type"] != operation_type for c in claims):
        return "operation_type"
    leases = []
    for m in opens:
        why = _check_open_v34(m)
        if why:
            return why
        if m["run_id"] != block["run_id"] or m["block"] != block["block"]:
            return "open of another run or block"
        claim = {k: m[k] for k in keys}
        if claim not in claims:
            return "open does not match a declared task"
        claims.remove(claim)
        leases.append(m["lease"])
    return identifier_problem(block["run_id"], block["block"], block["tasks"], leases)


check_block._v34 = _check_block_v34
check_exchange._v34 = getattr(ad.check_exchange, "_v34", ad.check_exchange)


def install() -> None:
    """Replace adapter_v3.check_block and adapter_v3.check_exchange by the functions of 3.6 in this process only
    (as_v36.py, run_controls_v36.py).  The file adapter_v3.py is not changed."""
    ad.check_block = check_block
    ad.check_exchange = check_exchange
