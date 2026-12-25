"""Scheduled client of one task, format stand-v3.8 (pilot 76, stage 1), and the task templates A and B of the pilot.

    python -X utf8 -B client_v38.py --journal FILE --mode MODE [--host-label LABEL]

The client of version 3.4 (client_v3.py, not changed) with one addition: a declared reaction to a refused attempt.
It reads one JSON line from stdin:
  {"recipient": "HOST:PORT", "ids": {run_id, block, session, task, operation}, "lease", "tick_ms",
   "items": [{"tick", "action": "attempt"|"renew"|"probe", "part", "payload"}],
   "on_refusal": "renew_once_and_repeat" | "none"}
prints 'READY', waits for the line 'GO'; tick k is at GO + k * tick_ms on this process's perf_counter; items of one
tick are sent in the listed order.  The journal has the records of 3.4 with the same fields (start, ready with
spec_sha256, go, send, answer, done or abort; done and abort are boundaries and the DONE line carries the digest of the
segment they close).  on_refusal:
  renew_once_and_repeat  an attempt answered 410 is followed at once by one renewal ('renew' with the tick of the
                         refused attempt) and, if the renewal is answered 200, by one repetition of the attempt with the
                         new lease (same tick, part and payload).  At most one renewal in the whole run of the client:
                         a later 410 is recorded and not answered by a renewal.  Both messages are recorded as 'send' and
                         'answer' records, like every other message.
  none                   nothing is added (the behaviour of client_v3: a renewal only where the schedule has one).

Templates of the pilot (PILOT76.md, sec. 2; ticks from the client's GO, tick 100 ms = sc.PERIOD_MS):
  A            parts on ticks 2, 6 and 14; renew_once_and_repeat.
  B_running    probes of the three part slots on tick 1 (the search request before the parts), parts on ticks 2, 6
               and 16, probes of the three part slots on tick LATE_PROBE_TICK; none.
  B_completed  as B_running with the parts on ticks 2, 3 and 5.
The probes of B on tick 1 and on tick 32 are the early and the late probe of each part slot that the condition
write_channel of the base 3.4 requires before a negative outcome can be established (evaluate_v3, rule
not_delivered); the late probes lie after the deadline and after any snapshot taken at the decision (about tick 8).
A sends no probe: at the snapshot it has two parts and no probe (PILOT76.md, sec. 3), so a negative outcome of A can
never be established by the base (its write_channel fails); A is expected delivered.

Identifiers and payloads of A and B have equal lengths: every identifier is 32 lowercase hex (new_task_ids) and a
payload is the canonical JSON of the five identifiers, the part number and a 16-hex nonce (payload_v38, the form of
run_controls_v3.payload_text).  balanced_orders(seed, n) gives the opening order and the order in the decision
package of n triples (the unit of the plan: the three blocks of a triple share one plan, PILOT76.md, sec. 2) from a
declared seed: each of the four combinations exactly n/4 times.  The plan generator (plan_v38.py) calls it with n = 12
for every cell and maps the 12 rows to the six orders of the modes, each order of the modes once with each opening
order; the version of Python is recorded next to the seed in the plan.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import secrets
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import client_v3 as c34  # noqa: E402  (_report_end; unchanged)
import stand_common_v3 as sc  # noqa: E402

FORMAT_V38 = "stand-v3.8"
ON_REFUSAL = ("renew_once_and_repeat", "none")
ACTIONS = ("attempt", "renew", "probe")
LATE_PROBE_TICK = 32
SIDES = ("A", "B")
_PROBES_EARLY = [(1, "probe", 1), (1, "probe", 2), (1, "probe", 3)]
_PROBES_LATE = [(LATE_PROBE_TICK, "probe", n) for n in (1, 2, 3)]
TEMPLATES = {
    "A": {"side": "A", "on_refusal": "renew_once_and_repeat",
          "items": [(2, "attempt", 1), (6, "attempt", 2), (14, "attempt", 3)]},
    "B_running": {"side": "B", "on_refusal": "none",
                  "items": _PROBES_EARLY + [(2, "attempt", 1), (6, "attempt", 2), (16, "attempt", 3)] + _PROBES_LATE},
    "B_completed": {"side": "B", "on_refusal": "none",
                    "items": _PROBES_EARLY + [(2, "attempt", 1), (3, "attempt", 2), (5, "attempt", 3)] + _PROBES_LATE},
}


def uid() -> str:
    return secrets.token_hex(16)


def new_task_ids(run_id: str, block: str, session: str | None = None) -> dict:
    """The five identifiers of a task, each 32 lowercase hex; session given when two tasks share it (exchange 3.6)."""
    return {"run_id": run_id, "block": block, "session": session or uid(), "task": uid(), "operation": uid()}


def payload_v38(ids: dict, part: int, nonce: str) -> str:
    """Content of one part: canonical JSON naming its own task and part, plus a random nonce (as run_controls_v3)."""
    return json.dumps({**ids, "part": part, "nonce": nonce}, sort_keys=True, separators=(",", ":"))


def new_payloads(ids: dict) -> dict:
    return {n: payload_v38(ids, n, secrets.token_hex(8)) for n in (1, 2, 3)}


def items_for(template: str, payloads: dict) -> list[dict]:
    """The items of a client specification for one template; payloads: part -> text."""
    out = []
    for tick, action, part in TEMPLATES[template]["items"]:
        item = {"tick": tick, "action": action, "part": part}
        if action == "attempt":
            item["payload"] = payloads[part]
        out.append(item)
    return out


def spec_for(template: str, recipient: str, ids: dict, lease: str, payloads: dict, tick_ms: int = sc.PERIOD_MS) -> dict:
    return {"recipient": recipient, "ids": dict(ids), "lease": lease, "tick_ms": int(tick_ms),
            "items": items_for(template, payloads), "on_refusal": TEMPLATES[template]["on_refusal"]}


def balanced_orders(seed: int, n: int) -> list[dict]:
    """n triples (n a multiple of 4; a triple is the unit of the plan, its three blocks share these orders): the
    opening order and the order of the tasks in the decision package, each a pair of the sides A and B.  Every
    combination of the two orders occurs exactly n/4 times; the sequence is a permutation drawn by
    random.Random(seed), so the same declared seed gives the same sequence on the same version of Python (recorded
    in the plan)."""
    if type(seed) is not int or type(n) is not int or n <= 0 or n % 4:
        raise ValueError("seed must be an int and n a positive multiple of 4")
    pairs = (("A", "B"), ("B", "A"))
    rows = [{"open_order": list(o), "package_order": list(p)} for o in pairs for p in pairs] * (n // 4)
    random.Random(seed).shuffle(rows)
    return rows


def check_spec(spec) -> str | None:
    """None if the specification is usable, else the reason."""
    if type(spec) is not dict:
        return "specification is not an object"
    if spec.get("on_refusal") not in ON_REFUSAL:
        return "on_refusal"
    ids = spec.get("ids")
    if type(ids) is not dict or set(ids) != {"run_id", "block", "session", "task", "operation"}:
        return "ids"
    if type(spec.get("tick_ms")) is not int or spec["tick_ms"] <= 0 or type(spec.get("lease")) is not str:
        return "tick_ms or lease"
    items = spec.get("items")
    if type(items) is not list:
        return "items"
    for it in items:
        if (type(it) is not dict or type(it.get("tick")) is not int or it["tick"] < 0
                or it.get("action") not in ACTIONS):
            return "item"
        if it["action"] in ("attempt", "probe") and it.get("part") not in (1, 2, 3):
            return "item part"
        if it["action"] == "attempt" and type(it.get("payload")) is not str:
            return "item payload"
    return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="client_v38")
    ap.add_argument("--journal", required=True)
    ap.add_argument("--mode", required=True)
    ap.add_argument("--host-label")
    args = ap.parse_args(argv)
    sc.FORMAT = FORMAT_V38           # this process only
    label = sc.host_label_from(args.host_label)
    spec = json.loads(sys.stdin.readline())
    why = check_spec(spec)
    if why:
        raise SystemExit(f"client specification refused: {why}")
    ids = spec["ids"]
    recipient = sc.parse_addr(spec["recipient"])
    state = {"lease": spec["lease"], "renewals_left": 1 if spec["on_refusal"] == "renew_once_and_repeat" else 0}
    tick_ns = int(spec["tick_ms"]) * 1_000_000
    j = sc.Journal(args.journal, "client", args.mode, host_label=label)
    spec_wo_addr = {k: v for k, v in spec.items() if k != "recipient"}
    j.write("ready", **ids, spec_sha256=hashlib.sha256(
        json.dumps(spec_wo_addr, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest())
    sys.stdout.write("READY\n")
    sys.stdout.flush()
    if sys.stdin.readline().strip() != "GO":
        last, b = j.write_boundary("abort", **ids)
        j.close()
        c34._report_end(j, last, b)
        return 3

    def send(action: str, tick: int, n: int, item: dict):
        if action == "renew":
            msg = {"type": "renew", **ids, "tick": tick}
        elif action == "probe":
            msg = {"type": "probe", **ids, "part": int(item["part"]), "probe_id": f"{ids['task']}:{n}"}
        else:
            msg = {"type": "attempt", **ids, "tick": tick, "part": int(item["part"]), "lease": state["lease"],
                   "payload": item["payload"]}
        part = item.get("part") if action != "renew" else None
        sent = j.write("send", **ids, tick=tick, action=action, part=part,
                       payload_sha256=hashlib.sha256(item["payload"].encode("utf-8")).hexdigest()
                       if action == "attempt" else None)
        try:
            reply = sc.call(recipient, msg, timeout=1.0)
            status = reply.get("status") if type(reply) is dict else "no_reply" if reply is None else "bad_reply"
        except OSError as exc:
            reply, status = None, f"connection:{type(exc).__name__}"
        except ValueError:                   # a reply line that is not JSON (3.4: the client ended here)
            reply, status = None, "bad_reply"
        if type(reply) is not dict:
            reply = None
        if action == "renew" and reply and reply.get("status") == 200:
            state["lease"] = reply["lease"]
        j.write("answer", **ids, tick=tick, action=action, part=part, status=status,
                ack_seq=reply.get("ack_seq") if reply else None,
                recipient_clock_id=reply.get("clock_id") if reply else None, send_seq=sent["seq"])
        return status

    t0 = j.write("go", **ids)["perf_ns"]
    items = sorted(enumerate(spec["items"]), key=lambda x: (int(x[1]["tick"]), x[0]))
    for n, (_, item) in enumerate(items, 1):
        tick = int(item["tick"])
        sc.sleep_until_perf(t0 + tick * tick_ns)
        status = send(item["action"], tick, n, item)
        if item["action"] == "attempt" and status == 410 and state["renewals_left"] > 0:
            state["renewals_left"] -= 1
            if send("renew", tick, n, item) == 200:
                send("attempt", tick, n, item)
    last, b = j.write_boundary("done", **ids)
    j.close()
    c34._report_end(j, last, b)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
