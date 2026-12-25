"""Executor of the decision loop, format stand-v3.8 (pilot 76, stage 1): the action of every mode is the rotation of
the lease of one task at the recipient.

    python -X utf8 -B executor_v38.py --mode MODE --journal-dir DIR --recipient HOST:PORT [--host-label LABEL]

The rule is the function decide of loop_v35.py, imported and called unchanged (loop_v35.decide(policy,
load_permille, phase), PILOT76.md, sec. 1); the executor of version 3.5 (loop_v35.Executor, the flag of the loop
service) is not used.  Message from the controller:
  apply {"type": "apply", "run_id", "block", "decision_id", "policy", "load_permille",
         "tasks": [{"key", "session", "task", "operation", "phase"}]}
exact key sets; run_id, block, decision_id, key and the three task identifiers 32 lowercase hex; policy one of
loop_v35.POLICIES; load_permille an int >= 0; phase "active", "quiet" or null (no label; decide then gives no_change
for the phase rules); one or two tasks with different keys and identifiers.  For every task, in the order of the
message, action = loop_v35.decide(policy, load_permille, phase):
  switch_variant  the rotate message of recipient_v38 (make_rotate: run_id, block, session, task, operation,
                  decision_id) is sent to the recipient; the record 'rotate_sent' (the task, its key, SHA-256 of the
                  line) is written before the send and 'action_applied' after the reply (reply_status,
                  recipient_clock_id, rotation_seq, confirmed);
  no_change       nothing is sent; 'action_applied' with action no_change and confirmed null.
A rotation is confirmed iff the recipient answers 200 with the same decision_id and task identifiers, a clock_id and a
rotation_seq.  Reply to the controller (recorded by it as action_ack): {"status": "ok", clock_id, decision_id,
apply_seq, results: [{key, action, confirmed, rotation_seq, applied_seq}]} when every rotation was confirmed,
otherwise {"status": 502, "error": "recipient did not confirm the rotation", ...same fields}.  A malformed message is
recorded as 'reject' (kind, reason, message_sha256) and answered 400.  'apply_received' records the inputs and the
actions computed from them (policy, load_permille, tasks [{key, phase}], actions [{key, action}], message_sha256).
The journal is <clock_id>.jsonl in DIR (role executor, a loop journal with its own clock); no address is recorded.
The program refuses to start (exit 2, a line 'REFUSED: ...' on stderr, no journal) unless the module loop_v35 it
imported is the file loop_v35.py next to this program and the SHA-256 of that file equals DECIDE_SHA256, the sum of
the freeze list (PILOT76.md, sec. 7); its start record names the program and the sum (decide_program, decide_sha256).
The sum is taken over the file of the imported module (LP.__file__), so the file checked is the code that runs.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import adapter_v3 as ad  # noqa: E402
import loop_v35 as LP  # noqa: E402  (decide, POLICIES, ACTIONS, PHASES; unchanged)
import recipient_v38 as R  # noqa: E402  (make_rotate)
import stand_common_v3 as sc  # noqa: E402

FORMAT_V38 = "stand-v3.8"
ROLE = "executor"
APPLY_KEYS = frozenset({"type", "run_id", "block", "decision_id", "policy", "load_permille", "tasks"})
APPLY_TASK_KEYS = frozenset({"key", "session", "task", "operation", "phase"})
PHASES = (None,) + tuple(LP.PHASES)
ROTATE_TIMEOUT_S = 5.0
DECIDE_PROGRAM = "loop_v35.py"
DECIDE_SHA256 = "4b9594814b508662c40986161db8117412801f493b95b46a396fd49848881c13"
_KIND = re.compile(r"[a-z_]{1,32}")


def decide_program_path() -> Path:
    """The file of the imported module loop_v35 (the code whose decide runs)."""
    return Path(LP.__file__).resolve()


def decide_program_sha256() -> str:
    return hashlib.sha256(decide_program_path().read_bytes()).hexdigest()


def decide_program_problem() -> str | None:
    """None if the imported loop_v35 is the file loop_v35.py next to this program and has the frozen SHA-256;
    otherwise the reason of refusal."""
    if decide_program_path() != (HERE / DECIDE_PROGRAM).resolve():
        return f"loop_v35 is imported from another file than the {DECIDE_PROGRAM} next to this program"
    digest = decide_program_sha256()
    if digest != DECIDE_SHA256:
        return f"{DECIDE_PROGRAM} has SHA-256 {digest}, the freeze list names {DECIDE_SHA256}"
    return None


def check_apply(msg) -> str | None:
    """None if msg is a valid apply, else the reason of refusal."""
    if type(msg) is not dict or set(msg) != APPLY_KEYS or msg.get("type") != "apply":
        return "apply keys"
    if not all(ad.opaque(msg[k]) for k in ("run_id", "block", "decision_id")):
        return "identifier is not 32 lowercase hex"
    if msg["policy"] not in LP.POLICIES:
        return "policy"
    if type(msg["load_permille"]) is not int or msg["load_permille"] < 0:
        return "load_permille"
    tasks = msg["tasks"]
    if type(tasks) is not list or not 1 <= len(tasks) <= 2:
        return "tasks: one or two"
    for t in tasks:
        if type(t) is not dict or set(t) != APPLY_TASK_KEYS:
            return "task keys"
        if not all(ad.opaque(t[k]) for k in ("key", "session", "task", "operation")):
            return "identifier is not 32 lowercase hex"
        if t["phase"] not in PHASES:
            return "phase"
    if len({t["key"] for t in tasks}) != len(tasks) or len({t["task"] for t in tasks}) != len(tasks):
        return "task repeated"
    return None


def actions_of(msg: dict) -> list[tuple[str, str]]:
    """(key, action) for every task of a valid apply: the unchanged rule loop_v35.decide."""
    return [(t["key"], LP.decide(msg["policy"], msg["load_permille"], t["phase"])) for t in msg["tasks"]]


def confirmed_by(reply, msg: dict, t: dict) -> bool:
    return (type(reply) is dict and reply.get("status") == 200 and reply.get("decision_id") == msg["decision_id"]
            and all(reply.get(f) == v for f, v in (("run_id", msg["run_id"]), ("block", msg["block"]),
                                                    ("session", t["session"]), ("task", t["task"]),
                                                    ("operation", t["operation"])))
            and type(reply.get("rotation_seq")) is int and type(reply.get("clock_id")) is str)


class Executor:
    def __init__(self, j: sc.Journal, recipient: tuple, label=None):
        self.j, self.recipient, self.label = j, recipient, label

    def reject(self, msg, raw, reason: str) -> dict:
        kind = msg.get("type") if isinstance(msg, dict) else None
        kind = kind if type(kind) is str and _KIND.fullmatch(kind) else "invalid"
        rec = self.j.write("reject", kind=kind, reason=reason, message_sha256=sc.sha256_text(raw))
        return {"status": 400, "error": reason, "reject_seq": rec["seq"], "clock_id": self.j.clock_id}

    def handle(self, msg, raw, server):
        kind = msg.get("type")
        if kind == "hello":
            return sc.hello(self.j, ROLE, self.label)
        if kind == "stop":
            sc.stop_server_later(server)
            return {"status": "ok"}
        if kind != "apply":
            return self.reject(msg, raw, "message type")
        why = check_apply(msg)
        if why:
            return self.reject(msg, raw, why)
        return self.apply(msg, raw)

    def apply(self, msg: dict, raw: str) -> dict:
        j = self.j
        run_id, block, did = msg["run_id"], msg["block"], msg["decision_id"]
        acts = actions_of(msg)
        rec = j.write("apply_received", run_id=run_id, block=block, decision_id=did, policy=msg["policy"],
                      load_permille=msg["load_permille"],
                      tasks=[{"key": t["key"], "phase": t["phase"]} for t in msg["tasks"]],
                      actions=[{"key": k, "action": a} for k, a in acts], message_sha256=sc.sha256_text(raw))
        results, all_confirmed = [], True
        for t, (key, action) in zip(msg["tasks"], acts):
            ids = {"run_id": run_id, "block": block, **{f: t[f] for f in ("session", "task", "operation")}}
            if action == "switch_variant":
                line = sc.dumps_line(R.make_rotate(ids, did))
                sent = j.write("rotate_sent", **ids, decision_id=did, key=key, message_sha256=sc.sha256_text(line))
                try:
                    reply = sc.call_line(self.recipient, line, timeout=ROTATE_TIMEOUT_S)
                    status = (reply.get("status") if type(reply) is dict else
                              "no_reply" if reply is None else "bad_reply")
                except (OSError, ValueError) as exc:
                    reply, status = None, f"connection:{type(exc).__name__}"
                ok = confirmed_by(reply, msg, t)
                all_confirmed = all_confirmed and ok
                applied = j.write("action_applied", run_id=run_id, block=block, decision_id=did, key=key, action=action,
                                  rotate_sent_seq=sent["seq"], reply_status=status,
                                  recipient_clock_id=reply.get("clock_id") if type(reply) is dict and
                                  type(reply.get("clock_id")) is str else None,
                                  rotation_seq=reply.get("rotation_seq") if ok else None, confirmed=ok)
            else:
                applied = j.write("action_applied", run_id=run_id, block=block, decision_id=did, key=key, action=action,
                                  rotate_sent_seq=None, reply_status=None, recipient_clock_id=None, rotation_seq=None,
                                  confirmed=None)
            results.append({"key": key, "action": action, "confirmed": applied["confirmed"],
                            "rotation_seq": applied["rotation_seq"], "applied_seq": applied["seq"]})
        out = {"clock_id": j.clock_id, "decision_id": did, "apply_seq": rec["seq"], "results": results}
        if not all_confirmed:
            return {"status": 502, "error": "recipient did not confirm the rotation", **out}
        return {"status": "ok", **out}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="executor_v38")
    ap.add_argument("--mode", required=True)
    ap.add_argument("--journal-dir", required=True)
    ap.add_argument("--recipient", required=True)
    ap.add_argument("--host-label", default=sc.LOOPBACK_LABEL)
    a = ap.parse_args(argv)
    why = decide_program_problem()
    if why:
        print(f"REFUSED: {why}", file=sys.stderr)
        return 2
    digest = decide_program_sha256()
    sc.FORMAT = FORMAT_V38           # this process only
    mode = sc.check_mode(a.mode)
    label = sc.check_label(a.host_label)
    jdir = Path(a.journal_dir)
    if not jdir.is_dir():
        raise SystemExit("journal directory does not exist")
    sc.require_fresh_dir(jdir, ROLE)
    recipient = sc.parse_addr(a.recipient)
    clock = sc.new_clock_id(ROLE)
    box = {}

    def on_ready(port):
        j = sc.Journal(jdir / f"{clock}.jsonl", ROLE, mode, clock_id=clock, host_label=label,
                       decide_program=DECIDE_PROGRAM, decide_sha256=digest)
        box["obj"] = Executor(j, recipient, label)

    server = sc.serve((sc.LOCAL_HOST, 0), lambda m, raw, s: box["obj"].handle(m, raw, s), on_ready=on_ready)
    try:
        server.serve_forever(poll_interval=0.05)
    finally:
        server.server_close()
        box["obj"].j.finish()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
