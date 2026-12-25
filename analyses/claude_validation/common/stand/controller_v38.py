"""Controller of the decision loop, format stand-v3.8 (pilot 76, PILOT76.md, sec. 1, 3, 5): one decision package per
block, the shadow decisions of every mode of the stage written before the decision of the assigned mode is executed.

    python -X utf8 -B controller_v38.py --mode MODE --journal-dir DIR --stage 1|2 --recipient HOST:PORT
        --forecaster HOST:PORT --executor HOST:PORT [--host-label LABEL]
        [--estimator-copy DIR --estimator-python PY]      (stage 2: the bridge to the estimator of Codex)

A role of the loop with its own clock and journal (<clock_id>.jsonl in DIR, role controller; no address recorded), as
the controller of 3.5 (loop_v35.Controller, not used); the delay D of PILOT76.md, sec. 5 is measured on its clock
(decide_received to action_ack).  The rule of every mode is the function decide of loop_v35.py, imported and called
unchanged; the program refuses to start unless the imported loop_v35 has the frozen SHA-256 (executor_v38's check).

Modes (PILOT76.md, sec. 1): K control_no_change (К), P direct_rule (П), D reference_phase (Д, the diagnostic bound,
stage 1), F phase_rule (Ф, stage 2).  Stage 1 computes K, P and D, stage 2 K, P and F.

Message (from the coordinator, 800 ms after clients_go):
  decide {"type": "decide", "run_id", "block", "policy", "stage", "execute",
          "tasks": [{"key", "session", "task", "operation"}], "diagnostic_reference"}
exact key sets; identifiers 32 lowercase hex; tasks in the declared order of the package (one or two, keys and task
identifiers different); policy the policy of the assigned mode, one of the modes of the stage; stage equal to the
controller's stage; execute a bool (false in the trial run: the decision is recorded and not executed);
diagnostic_reference: stage 1 {key: "active" | "quiet"} for every task (the reference of the closed plan, given by the
coordinator outside the package; it is the phase input of D only), stage 2 null.
Steps (each recorded before the next):
  1. decide_received (policy, stage, execute, SHA-256 of the line);
  2. observe to the recipient (recipient_v38: a fresh observe_id) -> observe_received (reply status, recipient clock,
     observe_seq, snapshot SHA-256);
  3. forecast to the forecaster (forecaster_v38) -> forecast_received (reply status, forecaster clock, forecast_id,
     value);
  4. the package (sidecheck_v38.package_from_observe): run_id, block, decision_id, the forecast (forecast_id,
     forecaster clock, value, interval, horizon, window, service clock, count_id), the observe reference (clock,
     observe_id, observe_seq, snapshot SHA-256, line_clock) and per task its key, the records of its prefix (seq,
     event, tick, part, status, payload_bytes) and its registered lines (lines, lines_complete, lines_reason);
     stage 2: per task the label of the estimator {value: active | quiet | null, reason, age_bound_ns,
     program_sha256}, taken through the bridge (estimator_v38.Bridge): the process of the block, prepared before the
     block (message prepare), gets one line built only from the registered lines of the two tasks
     (estimator_v38.registration_of_task, until_ns of line_clock), and the labels are taken at once by at_use with the
     age source elapsed = now - the moment observe was sent, on this controller's perf_counter (read after the reply
     of the estimator: the age includes the exchange with it); record 'estimate' (status, reason, program SHA-256, the
     input, its aliases -> keys, its SHA-256, the reply and its SHA-256, elapsed_ns, send_elapsed_ns - the time of the
     exchange of the input line and the reply line with the process, on the same clock -, the labels).  Absence,
     overdue and ambiguity give the label null ('нет') with the reason, and F gives
     no_change (decide with phase None), each case in the denominator; without a bridge (a test run of stage 2) every
     label is null with the reason estimator_not_configured.  Role, cell, template and the reference are not in the
     package;
  5. decision: the package whole and its SHA-256, the shadow decisions of every mode of the stage per task
     (mode, policy, phase input, action = loop_v35.decide(policy, value, phase): K and P read no phase, D reads the
     diagnostic reference of its task, F the label of its task), the assigned decision (the shadow decision of the
     assigned mode), the diagnostic reference apart (stage 1), inputs (forecast_id, observe_id), the rule text;
  6. execute: decision_sent (SHA-256 of the apply line) -> apply to executor_v38 (policy, value, per task key,
     identifiers and the phase input of the assigned mode) -> action_ack (reply status, executor clock, apply_seq,
     results); trial: not_executed (reason trial), nothing is sent;
  7. stage 2 with a bridge: the end of the process of the estimator is awaited only now (after action_ack or
     not_executed, outside the delay D): estimator_end (returncode, killed).
A failed observe or forecast ends the decision before step 4: decide_refused (step, reason), reply 502 (the block has
no decision: 'не исполнен').  A malformed message: reject (kind, reason, message_sha256), reply 400.
Reply: {"status": "ok", clock_id, decision_id, package_sha256, actions [{key, action}], executed, ack_status}.

Message prepare (stage 2 with a bridge, from the coordinator before block_start and background_go of the block):
{"type": "prepare", "run_id", "block"} (exact key set, 32 hex): one process of the estimator is started for the block
and its ready line awaited (PILOT132.md, item 1); record estimator_prepare (status, reason, program SHA-256,
elapsed_ns); reply {"status": "ok", "ready", "reason", clock_id, prepare_seq}.  Refused (400) in stage 1 and without a
bridge.  The start record names the program of the estimator and its SHA-256 (field estimator) when a bridge is given;
the bridge refuses to start (exit 2) when the copy differs from the frozen files.
"""
from __future__ import annotations

import argparse
import re
import sys
import time
import uuid
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import adapter_v3 as ad  # noqa: E402
import estimator_v38 as ES  # noqa: E402  (Bridge, registration_of_task, until_of)
import executor_v38 as EX  # noqa: E402  (the check of the frozen loop_v35.py)
import forecaster_v38 as FC  # noqa: E402  (make_forecast)
import loop_v35 as LP  # noqa: E402  (decide, POLICIES, PHASES, RULE_TEXT; unchanged)
import recipient_v38 as RV  # noqa: E402  (make_observe)
import sidecheck_v38 as SC38  # noqa: E402  (package_from_observe, package_sha256)
import stand_common_v3 as sc  # noqa: E402

FORMAT_V38 = "stand-v3.8"
ROLE = "controller"
DECIDE_KEYS = frozenset({"type", "run_id", "block", "policy", "stage", "execute", "tasks", "diagnostic_reference"})
PREPARE_KEYS = frozenset({"type", "run_id", "block"})
TASK_KEYS = frozenset({"key", "session", "task", "operation"})
MODE_OF = {"control_no_change": "K", "direct_rule": "P", "reference_phase": "D", "phase_rule": "F"}
POLICY_OF = {m: p for p, m in MODE_OF.items()}
STAGE_MODES = {1: ("K", "P", "D"), 2: ("K", "P", "F")}
ESTIMATOR_ABSENT = "estimator_not_configured"
CALL_TIMEOUT_S = 10.0
_KIND = re.compile(r"[a-z_]{1,32}")


def make_prepare(run_id: str, block: str) -> dict:
    return {"type": "prepare", "run_id": run_id, "block": block}


def check_prepare(msg) -> str | None:
    if type(msg) is not dict or set(msg) != PREPARE_KEYS or msg.get("type") != "prepare":
        return "prepare keys"
    if not all(ad.opaque(msg[k]) for k in ("run_id", "block")):
        return "identifier is not 32 lowercase hex"
    return None


def check_decide(msg, stage: int) -> str | None:
    """None if msg is a valid decide for a controller of this stage, else the reason."""
    if type(msg) is not dict or set(msg) != DECIDE_KEYS or msg.get("type") != "decide":
        return "decide keys"
    if not all(ad.opaque(msg[k]) for k in ("run_id", "block")):
        return "identifier is not 32 lowercase hex"
    if msg["stage"] != stage or type(msg["stage"]) is not int:
        return "stage"
    if MODE_OF.get(msg["policy"]) not in STAGE_MODES[stage]:
        return "policy of another stage"
    if type(msg["execute"]) is not bool:
        return "execute"
    tasks = msg["tasks"]
    if type(tasks) is not list or not 1 <= len(tasks) <= 2:
        return "tasks: one or two"
    for t in tasks:
        if type(t) is not dict or set(t) != TASK_KEYS or not all(ad.opaque(t[k]) for k in TASK_KEYS):
            return "task keys"
    if len({t["key"] for t in tasks}) != len(tasks) or len({t["task"] for t in tasks}) != len(tasks):
        return "task repeated"
    ref = msg["diagnostic_reference"]
    if stage == 1:
        if (type(ref) is not dict or set(ref) != {t["key"] for t in tasks}
                or not all(v in LP.PHASES for v in ref.values())):
            return "diagnostic_reference"
    elif ref is not None:
        return "diagnostic_reference"
    return None


def shadow_decisions(stage: int, value: int, keys: list, reference: dict | None, labels: dict | None) -> list:
    """The decision of every mode of the stage per task: [{mode, policy, actions: [{key, phase, action}]}]."""
    out = []
    for mode in STAGE_MODES[stage]:
        policy = POLICY_OF[mode]
        acts = []
        for k in keys:
            phase = (reference or {}).get(k) if mode == "D" else (labels or {}).get(k) if mode == "F" else None
            acts.append({"key": k, "phase": phase, "action": LP.decide(policy, value, phase)})
        out.append({"mode": mode, "policy": policy, "actions": acts})
    return out


def forecast_in_package(r: dict) -> dict:
    return {"forecast_id": r["forecast_id"], "forecaster_clock_id": r["clock_id"],
            "value_permille": r["value_permille"],
            "interval_low_permille": r["interval_low_permille"], "interval_high_permille": r["interval_high_permille"],
            "horizon_ms": r["horizon_ms"], "window_ns": r["window_ns"], "service_clock_id": r["service_clock_id"],
            "count_id": r["count_id"]}


def forecast_ok(r) -> bool:
    return (type(r) is dict and r.get("status") == "ok" and ad.opaque(r.get("forecast_id"))
            and type(r.get("value_permille")) is int and r["value_permille"] >= 0
            and all(type(r.get(k)) is int for k in ("interval_low_permille", "interval_high_permille", "horizon_ms",
                                                    "window_ns"))
            and all(type(r.get(k)) is str for k in ("clock_id", "service_clock_id", "count_id")))


class Controller:
    def __init__(self, j: sc.Journal, addrs: dict, stage: int, label=None, bridge=None):
        self.j, self.addrs, self.stage, self.label, self.bridge = j, addrs, stage, label, bridge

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
            if self.bridge is not None:
                self.bridge.close_all()
            sc.stop_server_later(server)
            return {"status": "ok"}
        if kind == "prepare":
            why = check_prepare(msg)
            if why is None and self.stage != 2:
                why = "prepare outside stage 2"
            if why is None and self.bridge is None:
                why = "estimator not configured"
            if why:
                return self.reject(msg, raw, why)
            return self.prepare(msg)
        if kind != "decide":
            return self.reject(msg, raw, "message type")
        why = check_decide(msg, self.stage)
        if why:
            return self.reject(msg, raw, why)
        try:
            return self.decide(msg, raw)
        finally:
            self.end_estimator(msg["run_id"], msg["block"])

    def prepare(self, msg: dict) -> dict:
        """Stage 2: the process of the estimator of this block, started and ready before the block's clocks."""
        rec = self.bridge.prepare(msg["block"])
        r = self.j.write("estimator_prepare", run_id=msg["run_id"], block=msg["block"], status=rec["status"],
                         reason=rec.get("reason"), program_sha256=rec["program_sha256"],
                         elapsed_ns=rec.get("elapsed_ns"))
        return {"status": "ok", "ready": rec["status"] == "ready", "reason": rec.get("reason"),
                "clock_id": self.j.clock_id, "prepare_seq": r["seq"]}

    def end_estimator(self, run_id: str, block: str) -> None:
        """Stage 2: the end of the process of the block, awaited after the decision (outside D)."""
        if self.bridge is None:
            return
        end = self.bridge.finish(block)
        if end is not None:
            self.j.write("estimator_end", run_id=run_id, block=block, returncode=end["returncode"],
                         killed=end["killed"])

    def labels(self, run_id: str, block: str, oid: str, pkg: dict, t_observe: int) -> dict:
        """Stage 2: the label of every task of the package (key -> phase input of F), written into the package."""
        out = {}
        if self.bridge is None:
            for t in pkg["tasks"]:
                t["label"] = {"value": None, "reason": ESTIMATOR_ABSENT, "age_bound_ns": None, "program_sha256": None}
                out[t["key"]] = None
            return out
        tasks = [{"ref": t["key"], "registration": ES.registration_of_task(t)} for t in pkg["tasks"]]
        est = self.bridge.ask(block, ES.until_of(pkg["observe"]), tasks,
                              lambda: time.perf_counter_ns() - t_observe)
        refs = {}
        if isinstance(est.get("input"), dict):
            names = [x["task"] for x in est["input"]["tasks"]]
            refs = dict(zip(names, [t["key"] for t in pkg["tasks"]]))
        labs = est["labels"]
        send = (est.get("send") or {}).get("elapsed_ns")
        self.j.write("estimate", run_id=run_id, block=block, observe_id=oid, status=est["status"],
                     reason=est.get("reason"), program_sha256=est["program_sha256"], input=est.get("input"),
                     aliases=refs, input_sha256=est.get("input_sha256"), reply=est.get("reply"),
                     reply_sha256=est.get("reply_sha256"), elapsed_ns=est.get("elapsed_ns"),
                     send_elapsed_ns=send if type(send) is int and send >= 0 else None,
                     labels=[{"key": t["key"], **labs[t["key"]]} for t in pkg["tasks"]])
        for t in pkg["tasks"]:
            x = labs[t["key"]]
            t["label"] = {"value": x["label"], "reason": x["reason"], "age_bound_ns": x["age_bound_ns"],
                          "program_sha256": est["program_sha256"]}
            out[t["key"]] = x["phase"]
        return out

    def _call(self, role, msg_or_line, timeout=CALL_TIMEOUT_S):
        try:
            if isinstance(msg_or_line, str):
                r = sc.call_line(self.addrs[role], msg_or_line, timeout=timeout)
            else:
                r = sc.call(self.addrs[role], msg_or_line, timeout=timeout)
            status = r.get("status") if type(r) is dict else "no_reply" if r is None else "bad_reply"
        except (OSError, ValueError) as exc:
            r, status = None, f"connection:{type(exc).__name__}"
        return (r if type(r) is dict else None), status

    def refused(self, run_id, block, step, reason) -> dict:
        rec = self.j.write("decide_refused", run_id=run_id, block=block, step=step, reason=reason)
        return {"status": 502, "error": f"{step}: {reason}", "clock_id": self.j.clock_id, "refused_seq": rec["seq"]}

    def decide(self, msg: dict, raw: str) -> dict:
        j = self.j
        run_id, block, policy, stage, execute = msg["run_id"], msg["block"], msg["policy"], msg["stage"], msg["execute"]
        j.write("decide_received", run_id=run_id, block=block, policy=policy, stage=stage, execute=execute,
                message_sha256=sc.sha256_text(raw))
        # 2. the snapshot of the block at the recipient (t_observe: the origin of the age source of the estimator)
        oid = uuid.uuid4().hex
        t_observe = time.perf_counter_ns()
        obs, status = self._call("recipient", RV.make_observe(run_id, block, oid))
        ok = (obs is not None and obs.get("status") == 200 and obs.get("observe_id") == oid
              and type(obs.get("observe_seq")) is int and type(obs.get("tasks")) is list)
        j.write("observe_received", run_id=run_id, block=block, observe_id=oid, reply_status=status,
                recipient_clock_id=obs.get("clock_id") if ok else None,
                observe_seq=obs.get("observe_seq") if ok else None,
                snapshot_sha256=obs.get("snapshot_sha256") if ok else None)
        if not ok:
            return self.refused(run_id, block, "observe", f"no snapshot of the recipient ({status})")
        # 3. the load forecast
        fr, fstatus = self._call("forecaster", FC.make_forecast(run_id, block))
        fok = forecast_ok(fr)
        j.write("forecast_received", run_id=run_id, block=block, reply_status=fstatus,
                forecaster_clock_id=fr.get("clock_id") if fok else None,
                forecast_id=fr.get("forecast_id") if fok else None,
                value_permille=fr.get("value_permille") if fok else None)
        if not fok:
            return self.refused(run_id, block, "forecast", f"no load forecast ({fstatus})")
        # 4. the package: keys and the prefix of the records, the forecast; nothing of role, cell or reference
        did = uuid.uuid4().hex
        tasks = msg["tasks"]
        keys = [t["key"] for t in tasks]
        try:
            pkg = SC38.package_from_observe(run_id, block, did, obs, {t["task"]: t["key"] for t in tasks},
                                            [t["task"] for t in tasks], forecast=forecast_in_package(fr))
        except (ValueError, KeyError, TypeError) as exc:
            return self.refused(run_id, block, "package", f"snapshot does not hold the tasks ({type(exc).__name__})")
        labels = None
        if stage == 2:                            # the labels at use, from the registered lines only
            labels = self.labels(run_id, block, oid, pkg, t_observe)
        value = fr["value_permille"]
        reference = msg["diagnostic_reference"] if stage == 1 else None
        shadow = shadow_decisions(stage, value, keys, reference, labels)
        mode = MODE_OF[policy]
        assigned = next(s["actions"] for s in shadow if s["mode"] == mode)
        psha = SC38.package_sha256(pkg)
        # 5. the decision with every shadow decision, before anything is executed
        j.write("decision", run_id=run_id, block=block, decision_id=did, policy=policy, pilot_mode=mode, stage=stage,
                execute=execute, package=pkg, package_sha256=psha, diagnostic_reference=reference, shadow=shadow,
                assigned=assigned, inputs=[fr["forecast_id"], oid], rule=LP.RULE_TEXT[policy])
        out = {"status": "ok", "clock_id": j.clock_id, "decision_id": did, "package_sha256": psha,
               "actions": [{"key": a["key"], "action": a["action"]} for a in assigned], "executed": False,
               "ack_status": None}
        if not execute:
            j.write("not_executed", run_id=run_id, block=block, decision_id=did, reason="trial")
            return out
        # 6. execution of the assigned decision by the executor (it calls the same decide on the same inputs)
        phase = {a["key"]: a["phase"] for a in assigned}
        line = sc.dumps_line({"type": "apply", "run_id": run_id, "block": block, "decision_id": did, "policy": policy,
                              "load_permille": value,
                              "tasks": [{**{f: t[f] for f in ("key", "session", "task", "operation")},
                                         "phase": phase[t["key"]]} for t in tasks]})
        j.write("decision_sent", run_id=run_id, block=block, decision_id=did, message_sha256=sc.sha256_text(line))
        ack, astatus = self._call("executor", line)
        j.write("action_ack", run_id=run_id, block=block, decision_id=did, reply_status=astatus,
                executor_clock_id=ack.get("clock_id") if ack and type(ack.get("clock_id")) is str else None,
                apply_seq=ack.get("apply_seq") if ack and type(ack.get("apply_seq")) is int else None,
                results=ack.get("results") if ack and type(ack.get("results")) is list else None)
        out.update(executed=True, ack_status=astatus)
        return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="controller_v38")
    ap.add_argument("--mode", required=True)
    ap.add_argument("--journal-dir", required=True)
    ap.add_argument("--stage", required=True, type=int, choices=(1, 2))
    ap.add_argument("--recipient", required=True)
    ap.add_argument("--forecaster", required=True)
    ap.add_argument("--executor", required=True)
    ap.add_argument("--host-label", default=sc.LOOPBACK_LABEL)
    ap.add_argument("--estimator-copy")
    ap.add_argument("--estimator-python")
    a = ap.parse_args(argv)
    why = EX.decide_program_problem()
    if why:
        print(f"REFUSED: {why}", file=sys.stderr)
        return 2
    bridge = None
    if (a.estimator_copy is None) != (a.estimator_python is None):
        print("REFUSED: --estimator-copy and --estimator-python go together", file=sys.stderr)
        return 2
    if a.estimator_copy is not None:
        if a.stage != 2:
            print("REFUSED: the estimator belongs to stage 2", file=sys.stderr)
            return 2
        try:
            bridge = ES.Bridge(Path(a.estimator_copy), a.estimator_python)
        except (ES.Refused, OSError) as exc:
            print(f"REFUSED: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 2
    digest = EX.decide_program_sha256()
    sc.FORMAT = FORMAT_V38           # this process only
    mode = sc.check_mode(a.mode)
    label = sc.check_label(a.host_label)
    jdir = Path(a.journal_dir)
    if not jdir.is_dir():
        raise SystemExit("journal directory does not exist")
    sc.require_fresh_dir(jdir, ROLE)
    addrs = {r: sc.parse_addr(getattr(a, r)) for r in ("recipient", "forecaster", "executor")}
    clock = sc.new_clock_id(ROLE)
    box = {}

    def on_ready(port):
        extra = {} if bridge is None else {"estimator": bridge.describe()}
        j = sc.Journal(jdir / f"{clock}.jsonl", ROLE, mode, clock_id=clock, host_label=label,
                       decide_program=EX.DECIDE_PROGRAM, decide_sha256=digest, stage=a.stage, **extra)
        box["obj"] = Controller(j, addrs, a.stage, label, bridge)

    server = sc.serve((sc.LOCAL_HOST, 0), lambda m, raw, s: box["obj"].handle(m, raw, s), on_ready=on_ready)
    try:
        server.serve_forever(poll_interval=0.05)
    finally:
        server.server_close()
        if bridge is not None:
            bridge.close_all()
        box["obj"].j.finish()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
