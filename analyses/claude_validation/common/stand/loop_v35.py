"""Version 3.5 (Codex message 66, item 2): the roles of the decision loop, each a separate process with its own
clock and its own journal (format stand-v3.5) in the loop directory of the run.

    python -X utf8 -B loop_v35.py --role guarded    --mode controls-3500 --journal-dir DIR
    python -X utf8 -B loop_v35.py --role forecaster --mode controls-3500 --journal-dir DIR --guarded HOST:PORT
    python -X utf8 -B loop_v35.py --role executor   --mode controls-3500 --journal-dir DIR --guarded HOST:PORT
    python -X utf8 -B loop_v35.py --role controller --mode controls-3500 --journal-dir DIR
                                  --forecaster HOST:PORT --executor HOST:PORT
    python -X utf8 -B loop_v35.py --role registrar  --mode controls-3500 --journal-dir DIR   (stdin protocol below)

guarded     the loop service: the stand's own flag process, a state flag 'variant' and nothing else.  It is not
            the delivery service of version 3.4 that answers the delivery tasks; the CPU and load of that service
            are not measured.  'cpu' records the process CPU time of this process (time.process_time_ns;
            node-level CPU is not measured: the field node_cpu names /proc/stat as the Linux source with value
            null).  'set_variant' records the change; for settle_ms
            afterwards 'ping' answers 503, then 200 (the readiness the executor measures).
forecaster  a stub: the load forecast and the phase estimate of a block are the values declared in the scenario
            ('stub' message, recorded as stub_set).  For a load forecast it first takes one CPU sample of the
            loop service and names it (sample_id, sample_seq, guarded clock): measured_at is the time of that
            sample on the service clock.  Two record types: load_forecast and phase_estimate.
controller  'decide' (one per block, from the coordinator): asks the forecaster for the load forecast (every
            policy) and, for phase_rule, the phase estimate or, for reference_phase, the reference phase; records
            each reply (forecast_received, received_at on the controller clock), decides by the policy's rule,
            records the decision with the ids of its inputs, sends it to the executor (decision_sent with the
            SHA-256 of the line) and records the executor's reply (action_ack).
executor    'apply': records the line (apply_received, SHA-256), applies the action (switch_variant: set_variant on
            the loop service; no_change: nothing), records action_applied (applied_at on the executor clock), then
            probes the service with 'ping' every 2 ms and records the readiness (ready_ns = first ok - applied_at,
            one clock).
registrar   independent registration of the outcome of the additional task (item 7).  Prints 'HELLO <json>' (its
            clock: the source id), waits for one stdin line with the records, writes outcome_registered for each,
            closes its journal and prints 'DONE <json>'.  In the local check the records are control records with a
            known outcome declared in the scenario, not an independent observation.

Test faults ('fault' message, recorded as fault_set; local controls only): controller lose_decision_record (the
decision record is not written, everything else as usual); executor delay_ms (wait before applying) and
bind_wrong_decision (action_applied and readiness carry another decision_id).  No action touches anything but the
flag of the loop service.  Every address is given at launch and never written to a journal.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import threading
import time
import uuid
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import stand_common_v3 as sc  # noqa: E402

FORMAT_V35 = "stand-v3.5"
ROLES = ("controller", "forecaster", "executor", "guarded", "registrar")
SERVER_ROLES = ("guarded", "forecaster", "executor", "controller")
POLICIES = ("control_no_change", "direct_rule", "phase_rule", "reference_phase")
ACTIONS = ("no_change", "switch_variant")
PHASES = ("active", "quiet")
LOAD_THRESHOLD_PERMILLE = 500
NODE_CPU = {"source": "/proc/stat", "value": None,
            "reason": "node-level CPU is not measured in version 3.5 (local check: process CPU time only)"}
RULE_TEXT = {
    "control_no_change": "no_change always (control); it receives the same load forecast",
    "direct_rule": f"switch_variant iff load_permille >= {LOAD_THRESHOLD_PERMILLE}; no phase input",
    "phase_rule": f"switch_variant iff load_permille >= {LOAD_THRESHOLD_PERMILLE} and phase estimate == active",
    "reference_phase": f"switch_variant iff load_permille >= {LOAD_THRESHOLD_PERMILLE} and reference phase == active "
                       "(diagnostic: the reference phase is not available to a controller)",
}
FAULTS = {"controller": ("lose_decision_record",), "executor": ("delay_ms", "bind_wrong_decision")}
PROBE_PERIOD_MS = 2
READY_TIMEOUT_MS = 2000


def decide(policy: str, load_permille: int, phase: str | None) -> str:
    """The rule of each policy (the recount applies the same function)."""
    if policy == "control_no_change":
        return "no_change"
    high = load_permille >= LOAD_THRESHOLD_PERMILLE
    if policy == "direct_rule":
        return "switch_variant" if high else "no_change"
    if policy in ("phase_rule", "reference_phase"):
        return "switch_variant" if high and phase == "active" else "no_change"
    raise ValueError(policy)


def sha_line(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def new_id() -> str:
    return uuid.uuid4().hex


def hello(j: sc.Journal, role: str, label) -> dict:
    out = sc.hello(j, role, label)
    out["format"] = FORMAT_V35
    return out


class Role:
    def __init__(self, role, j, label, addrs):
        self.role, self.j, self.label, self.addrs = role, j, label, addrs
        self.faults: dict = {}           # block -> {kind: value}
        self.lock = threading.Lock()

    def common(self, msg, server):
        kind = msg.get("type")
        if kind == "hello":
            return hello(self.j, self.role, self.label)
        if kind == "stop":
            sc.stop_server_later(server)
            return {"status": "ok"}
        if kind == "fault":
            k, block = msg.get("kind"), msg.get("block")
            if k not in FAULTS.get(self.role, ()):
                return {"status": "error", "error": "fault kind"}
            value = msg.get("value", True)
            self.faults.setdefault(block, {})[k] = value
            self.j.write("fault_set", run_id=msg["run_id"], block=block, kind=k, value=value)
            return {"status": "ok"}
        return None


class Guarded(Role):
    def __init__(self, *a):
        super().__init__(*a)
        self.variant, self.ready_at = 0, 0

    def handle(self, msg, raw, server):
        out = self.common(msg, server)
        if out is not None:
            return out
        kind = msg.get("type")
        if kind == "ping":
            ok = time.perf_counter_ns() >= self.ready_at
            return {"status": 200 if ok else 503, "variant": self.variant}
        if kind == "cpu":
            cpu = time.process_time_ns()
            rec = self.j.write("cpu_sample", run_id=msg["run_id"], block=msg["block"], sample_id=msg["sample_id"],
                               process_cpu_ns=cpu, cpu_kind="process_cpu_time", cpu_function="time.process_time_ns",
                               node_cpu=dict(NODE_CPU))
            return {"status": "ok", "clock_id": self.j.clock_id, "sample_id": msg["sample_id"], "sample_seq": rec["seq"],
                    "process_cpu_ns": cpu}
        if kind == "set_variant":
            settle = int(msg.get("settle_ms", 0))
            with self.lock:
                prev = self.variant
                self.variant = 1 - prev
                rec = self.j.write("variant_set", run_id=msg["run_id"], block=msg["block"],
                                   decision_id=msg["decision_id"], previous=prev, variant=self.variant, settle_ms=settle)
                self.ready_at = rec["perf_ns"] + settle * 1_000_000
            return {"status": "ok", "clock_id": self.j.clock_id, "variant_seq": rec["seq"], "variant": self.variant}
        return {"status": "error", "error": "type"}


class Forecaster(Role):
    def __init__(self, *a):
        super().__init__(*a)
        self.stub: dict = {}

    def handle(self, msg, raw, server):
        out = self.common(msg, server)
        if out is not None:
            return out
        kind = msg.get("type")
        if kind == "stub":
            v = {k: msg[k] for k in ("load_permille", "horizon_ms", "phase_estimate", "reference_phase")}
            self.stub[msg["block"]] = v
            self.j.write("stub_set", run_id=msg["run_id"], block=msg["block"], **v)
            return {"status": "ok"}
        if kind == "forecast":
            block, what = msg["block"], msg["kind"]
            st = self.stub.get(block)
            if st is None:
                return {"status": 404, "error": "no stub for block"}
            fid = new_id()
            if what == "load":
                sid = new_id()
                r = sc.call(self.addrs["guarded"], {"type": "cpu", "run_id": msg["run_id"], "block": block,
                                                    "sample_id": sid}, timeout=5.0)
                if not r or r.get("status") != "ok":
                    return {"status": 502, "error": "no CPU sample"}
                self.j.write("load_forecast", run_id=msg["run_id"], block=block, forecast_id=fid,
                             value_permille=st["load_permille"], horizon_ms=st["horizon_ms"], basis="declared_stub",
                             source_role="guarded", source_clock_id=r["clock_id"], sample_id=sid,
                             sample_seq=r["sample_seq"], source_process_cpu_ns=r["process_cpu_ns"])
                return {"status": "ok", "clock_id": self.j.clock_id, "forecast_id": fid, "kind": "load",
                        "value": st["load_permille"]}
            if what in ("phase_estimate", "phase_reference"):
                ref = what == "phase_reference"
                phase = st["reference_phase"] if ref else st["phase_estimate"]
                self.j.write("phase_estimate", run_id=msg["run_id"], block=block, forecast_id=fid, phase=phase,
                             kind="reference" if ref else "estimate", available_to_controller=not ref,
                             basis="declared_stub")
                return {"status": "ok", "clock_id": self.j.clock_id, "forecast_id": fid, "kind": "phase",
                        "value": phase}
            return {"status": "error", "error": "forecast kind"}
        return {"status": "error", "error": "type"}


class Executor(Role):
    def handle(self, msg, raw, server):
        out = self.common(msg, server)
        if out is not None:
            return out
        if msg.get("type") != "apply":
            return {"status": "error", "error": "type"}
        run_id, block, did, action = msg["run_id"], msg["block"], msg["decision_id"], msg["action"]
        self.j.write("apply_received", run_id=run_id, block=block, decision_id=did, action=action,
                     message_sha256=sha_line(raw))
        f = self.faults.get(block, {})
        delay = int(f.get("delay_ms", 0))
        if delay:
            time.sleep(delay / 1000)
        rec_id = new_id() if f.get("bind_wrong_decision") else did
        g_clock = g_seq = None
        if action == "switch_variant":
            r = sc.call(self.addrs["guarded"], {"type": "set_variant", "run_id": run_id, "block": block,
                                                "decision_id": did, "settle_ms": int(msg.get("settle_ms", 0))},
                        timeout=5.0)
            if not r or r.get("status") != "ok":
                return {"status": 502, "error": "loop service did not confirm the change"}
            g_clock, g_seq = r["clock_id"], r["variant_seq"]
        applied = self.j.write("action_applied", run_id=run_id, block=block, decision_id=rec_id, action=action,
                               guarded_clock_id=g_clock, variant_seq=g_seq, delay_injected_ms=delay)
        attempts, first_ok = 0, None
        end = applied["perf_ns"] + READY_TIMEOUT_MS * 1_000_000
        while time.perf_counter_ns() < end:
            attempts += 1
            try:
                r = sc.call(self.addrs["guarded"], {"type": "ping"}, timeout=1.0)
            except OSError:
                r = None
            now = time.perf_counter_ns()
            if r and r.get("status") == 200:
                first_ok = now
                break
            time.sleep(PROBE_PERIOD_MS / 1000)
        rd = self.j.write("readiness", run_id=run_id, block=block, decision_id=rec_id, applied_seq=applied["seq"],
                          first_ok_perf_ns=first_ok, ready_ns=None if first_ok is None else first_ok - applied["perf_ns"],
                          attempts=attempts, status="ready" if first_ok is not None else "timeout",
                          probe_period_ms=PROBE_PERIOD_MS)
        return {"status": "ok", "clock_id": self.j.clock_id, "decision_id": did, "applied_seq": applied["seq"],
                "readiness_seq": rd["seq"]}


class Controller(Role):
    def handle(self, msg, raw, server):
        out = self.common(msg, server)
        if out is not None:
            return out
        if msg.get("type") != "decide":
            return {"status": "error", "error": "type"}
        run_id, block, policy = msg["run_id"], msg["block"], msg["policy"]
        if policy not in POLICIES:
            return {"status": "error", "error": "policy"}
        self.j.write("decide_received", run_id=run_id, block=block, policy=policy, message_sha256=sha_line(raw))
        wants = ["load"] + {"phase_rule": ["phase_estimate"], "reference_phase": ["phase_reference"]}.get(policy, [])
        got = {}
        for w in wants:
            r = sc.call(self.addrs["forecaster"], {"type": "forecast", "run_id": run_id, "block": block, "kind": w},
                        timeout=10.0)
            if not r or r.get("status") != "ok":
                return {"status": 502, "error": f"no {w} forecast"}
            self.j.write("forecast_received", run_id=run_id, block=block, kind=r["kind"], forecast_id=r["forecast_id"],
                         forecaster_clock_id=r["clock_id"], value=r["value"])
            got[r["kind"]] = r
        action = decide(policy, got["load"]["value"], got.get("phase", {}).get("value"))
        did = new_id()
        if not self.faults.get(block, {}).get("lose_decision_record"):
            self.j.write("decision", run_id=run_id, block=block, decision_id=did, policy=policy, action=action,
                         inputs=[got[k]["forecast_id"] for k in ("load", "phase") if k in got], rule=RULE_TEXT[policy])
        line = sc.dumps_line({"type": "apply", "run_id": run_id, "block": block, "decision_id": did,
                              "action": action, "settle_ms": int(msg.get("settle_ms", 0))})
        self.j.write("decision_sent", run_id=run_id, block=block, decision_id=did, message_sha256=sha_line(line))
        try:
            r = sc.call_line(self.addrs["executor"], line, timeout=10.0)
        except OSError as exc:
            r = {"status": f"connection:{type(exc).__name__}"}
        r = r or {}
        self.j.write("action_ack", run_id=run_id, block=block, decision_id=did, reply_status=r.get("status"),
                     executor_clock_id=r.get("clock_id"), applied_seq=r.get("applied_seq"),
                     readiness_seq=r.get("readiness_seq"))
        return {"status": "ok", "clock_id": self.j.clock_id, "decision_id": did, "action": action}


CLASSES = {"guarded": Guarded, "forecaster": Forecaster, "executor": Executor, "controller": Controller}


def run_registrar(j: sc.Journal, label) -> int:
    sys.stdout.write("HELLO " + json.dumps(hello(j, "registrar", label), sort_keys=True) + "\n")
    sys.stdout.flush()
    line = sys.stdin.readline()
    spec = json.loads(line) if line.strip() else {"records": []}
    n = 0
    for item in spec["records"]:
        j.write("outcome_registered", **{k: item[k] for k in ("run_id", "block", "session", "task", "operation")},
                side=item["side"], outcome=item["outcome"], source_id=j.clock_id,
                basis="control_record_known_outcome")
        n += 1
    j.finish()
    sys.stdout.write("DONE " + json.dumps({"clock_id": j.clock_id, "records": n}) + "\n")
    sys.stdout.flush()
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="loop_v35")
    ap.add_argument("--role", required=True, choices=ROLES)
    ap.add_argument("--mode", required=True)
    ap.add_argument("--journal-dir", required=True)
    ap.add_argument("--host-label", default=sc.LOOPBACK_LABEL)
    ap.add_argument("--guarded")
    ap.add_argument("--forecaster")
    ap.add_argument("--executor")
    a = ap.parse_args(argv)
    sc.FORMAT = FORMAT_V35
    mode = sc.check_mode(a.mode)
    label = sc.check_label(a.host_label)
    jdir = Path(a.journal_dir)
    if not jdir.is_dir():
        raise SystemExit("journal directory does not exist")
    sc.require_fresh_dir(jdir, a.role)
    clock = sc.new_clock_id(a.role)
    if a.role == "registrar":
        return run_registrar(sc.Journal(jdir / f"{clock}.jsonl", a.role, mode, clock_id=clock, host_label=label),
                             label)
    need = {"forecaster": ("guarded",), "executor": ("guarded",), "controller": ("forecaster", "executor")}
    addrs = {}
    for r in need.get(a.role, ()):
        text = getattr(a, r)
        if not text:
            raise SystemExit(f"{a.role} needs --{r} HOST:PORT")
        addrs[r] = sc.parse_addr(text)
    box = {}

    def on_ready(port):
        j = sc.Journal(jdir / f"{clock}.jsonl", a.role, mode, clock_id=clock, host_label=label)
        box["obj"] = CLASSES[a.role](a.role, j, label, addrs)

    server = sc.serve((sc.LOCAL_HOST, 0), lambda m, raw, s: box["obj"].handle(m, raw, s), on_ready=on_ready)
    try:
        server.serve_forever(poll_interval=0.05)
    finally:
        server.server_close()
        box["obj"].j.finish()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
