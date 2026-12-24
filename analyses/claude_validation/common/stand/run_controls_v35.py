"""Coordinator of the version-3.5 controls (Codex message 66, item 2); recount with evaluate_v35.py.

    python -X utf8 -B run_controls_v35.py <new evidence dir> [--only P1,P2]

Local run only (127.0.0.1, placement local-loopback, mode controls-3500).  Every block runs as in version 3.4
(run_controls_v3.Coordinator, unchanged): the recipient, the meter, the test service and the clients are the
version-3.4 programs started through as_v35.py, so their journals carry stand-v3.5.  Added:

* run_start names the assignment file and the expectations file and their SHA-256 (both copied byte for byte
  into the evidence directory before the first record); every declare_block carries the policy of its control
  from the assignment and policy_available_to_controller (false only for reference_phase);
* the loop roles (loop_v35.py: guarded, forecaster, executor, controller) start after the three nodes, each in its
  own process with its own journal under loop/; the coordinator records loop_hello for each before the first block;
* before block_start: the declared stub values go to the forecaster, the test faults of the block go to their roles
  (loop_fault; coverage_record_dropped as fault_injected);
* after clients_go a separate thread records decide_sent, asks the controller and records decide_reply; the thread
  ends before the cut round of the block;
* after the last block the registrar (loop_v35.py --role registrar) writes the control records of the scenario;
  the coordinator records loop_hello and registrar_done.

The block files are recounted with the base module of evaluate_v35 (evaluate_v3.py with stand-v3.5 accepted); their
recount.program_sha256 still names evaluate_v3.py.  The constants changed here (stand_common_v3.FORMAT,
run_controls_v3.PY, run_controls_v3.E) are changed only inside main(), i.e. in this process.

Exit 0 only if every expectation of expected_v35.json (declared before the run) is reproduced.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import threading
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import run_controls_v3 as RC  # noqa: E402
import stand_common_v3 as sc  # noqa: E402
import evaluate_v35 as V  # noqa: E402
import loop_v35 as LP  # noqa: E402

BASE_PY = [sys.executable, "-X", "utf8", "-B"]
SCENARIO, ASSIGNMENT, EXPECTED = "scenario_loop_v35.json", "assignment_v35.json", "expected_v35.json"
SIDES = RC.SIDES


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _readline(p, timeout=20.0) -> str:
    box = []
    th = threading.Thread(target=lambda: box.append(p.stdout.readline()), daemon=True)
    th.start()
    th.join(timeout=timeout)
    return box[0].strip() if box else ""


class Coordinator35(RC.Coordinator):
    def __init__(self, out: Path, scen: dict, raw: bytes, run_id: str, assign_raw: bytes, exp_raw: bytes):
        # as RC.Coordinator.__init__ for a local run; run_start also names the assignment and the expectations
        placement = {"deployment": "local-loopback", "hosts": {r: sc.LOOPBACK_LABEL for r in sc.PLACEMENT_ROLES}}
        self.out, self.scen, self.remote, self.only = out, scen, False, None
        self.placement = placement
        self.mode = scen["mode"]
        self.window_ms = sc.MODES[self.mode]
        self.jdir = out / "journals"
        self.run_id = run_id
        self.j = sc.Journal(self.jdir / "coordinator.jsonl", "coordinator", self.mode,
                            host_label=placement["hosts"]["coordinator"])
        self.j.write("run_start", run_id=run_id, scenario_id=scen["scenario_id"], scenario_sha256=sha(raw),
                     deployment="local", only=None, wire56_sha256=None, placement=placement,
                     assignment_file="assignment.json", assignment_sha256=sha(assign_raw),
                     expectations_file="expected.json", expectations_sha256=sha(exp_raw))
        self.addrs = {}
        self.procs, self.pids = [], {}
        self.blocks_dir = out / "blocks"
        self.assembled, self.chain_of = {}, {}
        self.current = None
        self.assignment = json.loads(assign_raw.decode("utf-8"))["blocks"]
        self.loop_addrs = {}
        self.lock35 = threading.Lock()
        self.block_pb = None
        self.loop_thread = None
        self.drop_cov = set()

    # ---- item 1
    def declare(self, plan):
        self.j.write("declare_mode", window_ns=self.window_ms * 1_000_000, deadline_ns=sc.DEADLINE_MS * 1_000_000,
                     period_ns=sc.PERIOD_MS * 1_000_000, window_slots=RC.ad.window_slots(self.window_ms, sc.PERIOD_MS),
                     planned_slots=list(sc.PLANNED_SLOTS), norm_ns=sc.NORM_MS * 1_000_000,
                     gap_ns=sc.GAP_MS * 1_000_000)
        for pb in plan:
            policy = self.assignment[pb["control"]]
            self.j.write("declare_block", run_id=self.run_id, block=pb["block"], control=pb["control"],
                         order=pb["order"], tasks_order=pb["tasks_order"], open_order=pb["open_order"],
                         block_message_sha256=sc.sha256_text(pb["block_line"]), policy=policy,
                         policy_available_to_controller=policy != "reference_phase")
            for side in SIDES:
                t = pb["tasks"][side]
                self.j.write("declare", **t["ids"], side=side, operation_type=self.scen["operation_type"],
                             parts=[{"part": n, "sha256": t["digests"][n]} for n in (1, 2, 3)],
                             request_ids=t["request_ids"], open_message_sha256=sc.sha256_text(t["open_line"]))

    # ---- loop roles
    def start_nodes(self):
        super().start_nodes()
        ldir = self.out / V.LOOP_DIR
        ldir.mkdir()

        def start(role, extra):
            p = subprocess.Popen(BASE_PY + [str(HERE / "loop_v35.py"), "--role", role, "--mode", self.mode,
                                            "--journal-dir", str(ldir), *extra],
                                 stdout=subprocess.PIPE, stdin=subprocess.DEVNULL, text=True, encoding="utf-8",
                                 cwd=str(HERE))
            self.procs.append(p)
            port = RC._read_ready(p, role)
            self.loop_addrs[role] = (sc.LOCAL_HOST, port)

        start("guarded", [])
        g = sc.format_addr(self.loop_addrs["guarded"])
        start("forecaster", ["--guarded", g])
        start("executor", ["--guarded", g])
        start("controller", ["--forecaster", sc.format_addr(self.loop_addrs["forecaster"]),
                             "--executor", sc.format_addr(self.loop_addrs["executor"])])

    def write_loop_hello(self, role, r):
        if not r or r.get("role") != role or r.get("format") != V.FORMAT_V35 or r.get("mode") != self.mode:
            raise RuntimeError(f"{role} did not answer hello in format {V.FORMAT_V35} and mode {self.mode}")
        self.j.write("loop_hello", node_role=role, node_clock_id=r["clock_id"], python=r["python"], node_mode=r["mode"],
                     perf_resolution_ns=r["clocks"]["perf_counter"]["resolution_ns"],
                     monotonic_resolution_ns=r["clocks"]["monotonic"]["resolution_ns"], host_label=r["host_label"],
                     clock_source=r["clock_source"])

    def loop_hellos(self):
        for role in ("guarded", "forecaster", "executor", "controller"):
            self.write_loop_hello(role, sc.call(self.loop_addrs[role], {"type": "hello"}))

    def run_block(self, pb, recipient_clock):
        spec, rid0, name = pb["spec"], self.run_id, pb["block"]
        lp = spec["loop"]
        r = sc.call(self.loop_addrs["forecaster"], {"type": "stub", "run_id": rid0, "block": name,
                                                    **{k: lp[k] for k in ("load_permille", "horizon_ms",
                                                                          "phase_estimate", "reference_phase")}})
        if not r or r.get("status") != "ok":
            raise RuntimeError(f"forecaster refused the stub: {r}")
        for f in lp.get("faults", []):
            r = sc.call(self.loop_addrs[f["target_role"]], {"type": "fault", "run_id": rid0, "block": name,
                                                             "kind": f["kind"], "value": f["value"]})
            if not r or r.get("status") != "ok":
                raise RuntimeError(f"{f['target_role']} refused the fault: {r}")
            self.j.write("loop_fault", run_id=rid0, block=name, kind=f["kind"], target_role=f["target_role"],
                         value=f["value"])
        self.drop_cov = set()
        if spec.get("coverage_record_dropped"):
            self.drop_cov = {pb["tasks"][spec["coverage_record_dropped"]]["ids"]["task"]}
            self.j.write("fault_injected", run_id=rid0, block=name, kind="coverage_record_dropped")
        self.block_pb, self.loop_thread = pb, None
        return super().run_block(pb, recipient_clock)

    def await_coverage(self, ids):
        with self.lock35:
            start = self.loop_thread is None
            if start:
                self.loop_thread = threading.Thread(target=self.run_loop, args=(self.block_pb,), daemon=True)
        if start:
            self.loop_thread.start()
        super().await_coverage(ids)

    def _await_coverage(self, ids):
        if ids["task"] not in self.drop_cov:
            return super()._await_coverage(ids)
        # test fault: the recipient is asked as usual, its reply is not recorded (the confirmation record is lost)
        timeout_ms = sc.DEADLINE_MS + 1500
        try:
            self.call("recipient", {"type": "await_coverage", **ids, "timeout_ms": timeout_ms},
                      timeout=timeout_ms / 1000 + 2)
        except OSError:
            pass
        return None

    def run_loop(self, pb):
        policy = self.assignment[pb["control"]]
        line = sc.dumps_line({"type": "decide", "run_id": self.run_id, "block": pb["block"], "policy": policy,
                              "settle_ms": int(pb["spec"]["loop"].get("settle_ms", 0))})
        self.j.write("decide_sent", run_id=self.run_id, block=pb["block"], policy=policy,
                     message_sha256=sc.sha256_text(line))
        try:
            r = sc.call_line(self.loop_addrs["controller"], line, timeout=15.0) or {}
        except OSError as exc:
            r = {"status": f"connection:{type(exc).__name__}"}
        action = r.get("action") if r.get("action") in LP.ACTIONS else None
        did = r.get("decision_id") if type(r.get("decision_id")) is str and len(r["decision_id"]) == 32 else None
        self.j.write("decide_reply", run_id=self.run_id, block=pb["block"], reply_status=r.get("status"),
                     controller_clock_id=r.get("clock_id"), decision_id=did, action=action)

    def cut_round(self, run_id, block):
        if self.loop_thread is not None:
            self.loop_thread.join(timeout=30)
        return super().cut_round(run_id, block)

    def registrar(self, plan):
        p = subprocess.Popen(BASE_PY + [str(HERE / "loop_v35.py"), "--role", "registrar", "--mode", self.mode,
                                        "--journal-dir", str(self.out / V.LOOP_DIR)],
                             stdout=subprocess.PIPE, stdin=subprocess.PIPE, text=True, encoding="utf-8", cwd=str(HERE))
        self.procs.append(p)
        line = _readline(p)
        if not line.startswith("HELLO "):
            raise RuntimeError(f"registrar did not start ({line!r})")
        self.write_loop_hello("registrar", json.loads(line[6:]))
        records = []
        for pb in plan:
            for side, outcome in pb["spec"].get("registrar", {}).items():
                records.append({**pb["tasks"][side]["ids"], "side": side, "outcome": outcome})
        p.stdin.write(json.dumps({"records": records}) + "\n")
        p.stdin.flush()
        line = _readline(p)
        rep = json.loads(line[5:]) if line.startswith("DONE ") else {}
        p.wait(timeout=30)
        self.j.write("registrar_done", run_id=self.run_id, registrar_clock_id=rep.get("clock_id"),
                     records=int(rep.get("records", 0)), reply_status="done" if rep else "no DONE line")

    def stop_nodes(self):
        for role in ("controller", "executor", "forecaster", "guarded"):
            try:
                sc.call(self.loop_addrs[role], {"type": "stop"}, timeout=5.0)
            except (OSError, KeyError):
                pass
        super().stop_nodes()

    def cleanup(self):
        for role in ("controller", "executor", "forecaster", "guarded"):
            try:
                sc.call(self.loop_addrs[role], {"type": "stop"}, timeout=2.0)
            except (OSError, KeyError):
                pass
        super().cleanup()


# ------------------------------------------------------------------ expectations

def _block_views(ev):
    loop = {b["control"]: b for b in ev["loop"]["blocks"]}
    joint = {b["control"]: b for b in ev["joint"]["blocks"]}
    reg = {r["control"]: r for r in ev["registrar"]["rows"]}
    return loop, joint, reg


def _phase(lb):
    p = lb.get("phase_input")
    return None if p is None else [p["kind"], p["phase"], p["available_to_controller"]]


GETTERS = {
    "policy": lambda lb, jb, rg: lb["policy"],
    "action": lambda lb, jb, rg: lb["action"],
    "chain": lambda lb, jb, rg: lb["chain"],
    "action_deadline": lambda lb, jb, rg: lb["action_deadline"]["state"],
    "usable": lambda lb, jb, rg: lb["usable_for_policy_comparison"],
    "phase_input": lambda lb, jb, rg: _phase(lb),
    "readiness": lambda lb, jb, rg: (lb.get("readiness") or {}).get("status"),
    "base_regular": lambda lb, jb, rg: jb["sides"]["regular"]["recipient_reading"]["outcome"],
    "base_additional": lambda lb, jb, rg: jb["sides"]["additional"]["recipient_reading"]["outcome"],
    "regular_goal": lambda lb, jb, rg: jb["sides"]["regular"]["goal"],
    "additional_goal": lambda lb, jb, rg: jb["sides"]["additional"]["goal"],
    "regular_reconciliation": lambda lb, jb, rg: jb["sides"]["regular"]["reconciliation"],
    "additional_reconciliation": lambda lb, jb, rg: jb["sides"]["additional"]["reconciliation"],
    "additional_recipient_deadline_covered":
        lambda lb, jb, rg: jb["sides"]["additional"]["recipient_reading"]["deadline_covered"] is not None,
    "joint": lambda lb, jb, rg: jb["joint"],
    "joint_reason": lambda lb, jb, rg: jb["joint_reason"],
    "registrar": lambda lb, jb, rg: (rg or {}).get("agreement"),
}


def check_expectations(ev: dict, exp: dict) -> list[dict]:
    checks = []

    def add(block, name, expected, got):
        checks.append({"block": block, "check": name, "expected": expected, "got": got, "ok": expected == got})

    run = exp["run"]
    add("run", "base integrity accepted", run["base_integrity_accepted"], ev["integrity"]["accepted"])
    ctl_of = {b["block"]: b["control"] for b in ev["loop"]["blocks"]}
    got = sorted({(ctl_of.get(f["block"], "run"), f["kind"]) for f in ev["loop"]["failures"]})
    add("run", "loop failures (control, kind)", sorted(map(tuple, run["loop_failures"])), got)
    add("run", "the same load forecast in every block", run["same_load_forecast_in_every_block"],
        ev["loop"]["summary"]["same_load_forecast_in_every_block"])
    add("run", "blocks with node-level CPU measured", run["node_cpu_measured_blocks"],
        ev["loop"]["summary"]["node_cpu_measured_blocks"])
    add("run", "integrity of version 3.5 accepted", run["integrity_v35_accepted"], ev["integrity_v35"]["accepted"])
    loop, joint, reg = _block_views(ev)
    for control, want in exp["blocks"].items():
        if control not in loop or control not in joint:
            add(control, "block present in the recount", True, False)
            continue
        for name, value in want.items():
            if name not in GETTERS:
                add(control, f"unknown expectation {name}", value, None)
                continue
            add(control, name, value, GETTERS[name](loop[control], joint[control], reg.get(control)))
    return [dict(c, expected=list(c["expected"]) if isinstance(c["expected"], tuple) else c["expected"]) for c in checks]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("evidence_dir")
    ap.add_argument("--only", help="comma-separated control names")
    a = ap.parse_args(argv)
    out = Path(a.evidence_dir).resolve()
    if out.exists():
        print(f"REFUSED: evidence directory exists: {out.name}", file=sys.stderr)
        return 2
    raw = (HERE / SCENARIO).read_bytes()
    assign_raw = (HERE / ASSIGNMENT).read_bytes()
    exp_raw = (HERE / EXPECTED).read_bytes()
    scen = json.loads(raw.decode("utf-8"))
    only = set(a.only.split(",")) if a.only else None
    if only and not only <= {b["control"] for b in scen["blocks"]}:
        print("REFUSED: unknown control in --only", file=sys.stderr)
        return 2
    # this process only: the version-3.4 programs write stand-v3.5, block files are recounted by the 3.5 base
    sc.FORMAT = V.FORMAT_V35
    RC.PY = BASE_PY + [str(HERE / "as_v35.py")]
    RC.E = V.M
    out.mkdir(parents=False)
    (out / "journals").mkdir()
    (out / "scenario.json").write_bytes(raw)
    (out / "assignment.json").write_bytes(assign_raw)
    (out / "expected.json").write_bytes(exp_raw)
    run_id, plan = RC.build_plan(scen, RC.uid(), only, None)
    co = Coordinator35(out, scen, raw, run_id, assign_raw, exp_raw)
    ok_run = False
    try:
        co.declare(plan)
        co.start_nodes()
        for role in ("service", "meter"):
            co.hello(role)
        clock = co.hello("recipient")
        co.loop_hellos()
        for pb in plan:
            clock = co.run_block(pb, clock)
        co.registrar(plan)
        co.stop_nodes()
        ok_run = True
    finally:
        if not ok_run:
            co.cleanup()
        co.seal_and_end(ok_run)
        co.j.close()
    r = subprocess.run(BASE_PY + [str(HERE / "evaluate_v35.py"), str(out), "--out", str(out / "evaluation.json")],
                       cwd=str(HERE))
    if r.returncode not in (0, 3):
        print("evaluate_v35.py refused the journals", file=sys.stderr)
        return 1
    ev = json.loads((out / "evaluation.json").read_text(encoding="utf-8"))
    exp = json.loads(exp_raw.decode("utf-8"))
    if only:
        exp = {**exp, "blocks": {k: v for k, v in exp["blocks"].items() if k in only}}
    checks = check_expectations(ev, exp)
    ok = bool(checks) and all(c["ok"] for c in checks)
    with open(out / "expectations.json", "x", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps({"evidence_kind": ev["evidence_kind"], "expected_sha256": sha(exp_raw),
                            "evaluate_v35_exit": r.returncode, "all_reproduced": ok, "checks": checks},
                           ensure_ascii=False, indent=1) + "\n")
    for c in checks:
        print(("OK  " if c["ok"] else "FAIL") + f" {c['block']}: {c['check']}: expected {c['expected']} got {c['got']}")
    print(f"{sum(c['ok'] for c in checks)}/{len(checks)} expectation checks reproduced")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
