"""Coordinator of the version-3.6 controls (Codex message 69, item 2); recount with evaluate_v36.py.

    python -X utf8 -B run_controls_v36.py <new evidence dir> [--only R0,S0]
    python -X utf8 -B run_controls_v36.py <new evidence dir> --set staggered [--only R7,S7]

--set staggered (second stored run, added after the review of the first one): scenario_v36_staggered.json and
expected_v36_staggered.json; every block of it has open_stagger_ms, and Coordinator36.run_block_staggered opens the
second task no earlier than open_stagger_ms after the first and gives each client its GO right after its own open, so
the two intervals overlap only partly and their deadlines are covered on different heartbeats.

Local run only (127.0.0.1, placement local-loopback, mode controls-3500).  Every block runs as in version 3.4
(run_controls_v3.Coordinator, unchanged): the recipient, the meter, the delivery service and the clients are the
version-3.4 programs started through as_v36.py, so their journals carry stand-v3.6 and the meter checks a block by the
identifier rule of 3.6 (adapter_v36: the two tasks of a block may share their session).  Changed here:

* the plan (build_plan): in a block of layout 'shared' both tasks get one session; the order of the tasks in the
  block message and the order of the opens come from the scenario (not drawn); every block message and both open
  lines are checked by adapter_v36.check_exchange before the first record;
* run_start names the expectations file and its SHA-256 (copied byte for byte into the evidence directory before the
  first record); every declare_block carries session_layout and reference_control;
* test fault coverage_record_dropped (scenario: the side): fault_injected with the task before block_start; the
  recipient is asked await_coverage as usual and its reply is not recorded (the coordinator's record is lost).

The block files are recounted with the base module of evaluate_v36 (evaluate_v3.py with stand-v3.6 accepted); their
recount.program_sha256 still names evaluate_v3.py.  The constants changed here (stand_common_v3.FORMAT,
run_controls_v3.PY, run_controls_v3.E, adapter_v3.check_block, adapter_v3.check_exchange) are changed only inside
main(), i.e. in this process.

Exit 0 only if every expectation of expected_v36.json (declared before the run) is reproduced.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import subprocess
import sys
import threading
import uuid
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import adapter_v3 as ad  # noqa: E402
import adapter_v36 as ad36  # noqa: E402
import run_controls_v3 as RC  # noqa: E402
import stand_common_v3 as sc  # noqa: E402
import evaluate_v36 as V  # noqa: E402

BASE_PY = [sys.executable, "-X", "utf8", "-B"]
SCENARIO, EXPECTED = "scenario_v36.json", "expected_v36.json"
SETS = {"first": (SCENARIO, EXPECTED),
        "staggered": ("scenario_v36_staggered.json", "expected_v36_staggered.json")}
SIDES = RC.SIDES
LABEL = V.LABEL


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_plan(scen: dict, run_id: str, only=None) -> tuple[str, list[dict]]:
    """As run_controls_v3.build_plan for a local run, with the session layout and the orders of the scenario."""
    window_ms = sc.MODES[scen["mode"]]
    plan = []
    for order, b in enumerate(scen["blocks"], 1):
        if only and b["control"] not in only:
            continue
        block = RC.uid()
        shared = RC.uid() if b["session_layout"] == "shared" else None
        tasks = {}
        for side in SIDES:
            ids = {"run_id": run_id, "block": block, "session": shared or RC.uid(), "task": RC.uid(),
                   "operation": RC.uid()}
            tasks[side] = {"ids": ids, "request_ids": [RC.uid() for _ in range(ad.PLANNED_PER_TASK)],
                           "lease": RC.uid()}
        tasks_order, open_order = list(b["tasks_order"]), list(b["open_order"])
        bmsg = ad.make_block(run_id, block, [{**tasks[s]["ids"], "operation_type": scen["operation_type"],
                                              "request_ids": tasks[s]["request_ids"]} for s in tasks_order], window_ms)
        opens = []
        for side in SIDES:
            tasks[side]["open_line"] = sc.dumps_line(ad.make_open(tasks[side]["ids"], scen["operation_type"],
                                                                  tasks[side]["lease"]))
            opens.append(json.loads(tasks[side]["open_line"]))
        why = ad36.check_exchange(bmsg, opens, window_ms, scen["operation_type"])
        if why:
            raise SystemExit(f"block {b['control']}: the exchange of 3.6 is refused: {why}")
        for side in SIDES:
            t = tasks[side]
            t["payloads"] = {n: RC.payload_text(t["ids"], n, secrets.token_hex(8)) for n in (1, 2, 3)}
            t["digests"] = {n: sc.sha256_text(t["payloads"][n]) for n in (1, 2, 3)}
        plan.append({"control": b["control"], "order": order, "block": block, "spec": b, "tasks": tasks,
                     "tasks_order": tasks_order, "open_order": open_order, "block_line": sc.dumps_line(bmsg)})
    return run_id, plan


class Coordinator36(RC.Coordinator):
    def __init__(self, out: Path, scen: dict, raw: bytes, run_id: str, exp_raw: bytes, only=None):
        # as RC.Coordinator.__init__ for a local run; run_start also names the expectations
        placement = {"deployment": "local-loopback", "hosts": {r: sc.LOOPBACK_LABEL for r in sc.PLACEMENT_ROLES}}
        self.out, self.scen, self.remote, self.only = out, scen, False, only
        self.placement = placement
        self.mode = scen["mode"]
        self.window_ms = sc.MODES[self.mode]
        self.jdir = out / "journals"
        self.run_id = run_id
        self.j = sc.Journal(self.jdir / "coordinator.jsonl", "coordinator", self.mode,
                            host_label=placement["hosts"]["coordinator"])
        self.j.write("run_start", run_id=run_id, scenario_id=scen["scenario_id"], scenario_sha256=sha(raw),
                     deployment="local", only=sorted(only) if only else None, wire56_sha256=None, placement=placement,
                     expectations_file="expected.json", expectations_sha256=sha(exp_raw))
        self.addrs = {}
        self.procs, self.pids = [], {}
        self.blocks_dir = out / "blocks"
        self.assembled, self.chain_of = {}, {}
        self.current = None
        self.drop_cov = set()

    def declare(self, plan):
        self.j.write("declare_mode", window_ns=self.window_ms * 1_000_000, deadline_ns=sc.DEADLINE_MS * 1_000_000,
                     period_ns=sc.PERIOD_MS * 1_000_000, window_slots=ad.window_slots(self.window_ms, sc.PERIOD_MS),
                     planned_slots=list(sc.PLANNED_SLOTS), norm_ns=sc.NORM_MS * 1_000_000,
                     gap_ns=sc.GAP_MS * 1_000_000)
        for pb in plan:
            spec = pb["spec"]
            self.j.write("declare_block", run_id=self.run_id, block=pb["block"], control=pb["control"],
                         order=pb["order"], tasks_order=pb["tasks_order"], open_order=pb["open_order"],
                         block_message_sha256=sc.sha256_text(pb["block_line"]),
                         session_layout=spec["session_layout"], reference_control=spec["reference_control"])
            for side in SIDES:
                t = pb["tasks"][side]
                self.j.write("declare", **t["ids"], side=side, operation_type=self.scen["operation_type"],
                             parts=[{"part": n, "sha256": t["digests"][n]} for n in (1, 2, 3)],
                             request_ids=t["request_ids"], open_message_sha256=sc.sha256_text(t["open_line"]))

    def run_block(self, pb, recipient_clock):
        spec = pb["spec"]
        self.drop_cov = set()
        if spec.get("coverage_record_dropped"):
            task = pb["tasks"][spec["coverage_record_dropped"]]["ids"]["task"]
            self.drop_cov = {task}
            self.j.write("fault_injected", run_id=self.run_id, block=pb["block"], kind="coverage_record_dropped",
                         task=task)
        if spec.get("open_stagger_ms") is not None:
            return self.run_block_staggered(pb, recipient_clock)
        return super().run_block(pb, recipient_clock)

    def run_block_staggered(self, pb, recipient_clock):
        """A block with staggered opens (second stored run, finding 1 of the review of 3.6): as
        run_controls_v3.Coordinator.run_block for a local block without the faults of 3.1-3.4, except that each client
        gets its GO right after its own open is confirmed, and the second open_sent is written no earlier than
        open_stagger_ms after the first (coordinator perf_counter).  The one clients_go record of the block follows the
        second GO.  Every other step and record is that of 3.4 (await_coverage per task in its own thread after both
        GO, session check, liveness probe, client cuts, end of the meter's session, cut round, block_end, block file)."""
        scen, spec, name, rid0 = self.scen, pb["spec"], pb["block"], self.run_id
        unsupported = [k for k in ("fresh_recipient", "service_delays", "meter_send_delays", "meter_suppress",
                                   "meter_crash", "coordinator_stop", "recipient_restart") if spec.get(k)]
        if unsupported:
            raise SystemExit(f"block {pb['control']}: not supported with staggered opens: {unsupported}")
        stagger_ns = int(spec["open_stagger_ms"]) * 1_000_000
        self.j.write("block_start", run_id=rid0, block=name)
        confirmed, unconfirmed = [], []
        clients = {}
        for side in SIDES:
            t = pb["tasks"][side]
            task_spec = next(x for x in spec["tasks"] if x["side"] == side)
            c_lease = t["lease"] if task_spec["initial_lease"] == "current" else RC.uid()
            p = subprocess.Popen(RC.PY + [str(HERE / "client_v3.py"), "--mode", self.mode, "--journal",
                                          str(self.jdir / f"client-{t['ids']['task']}.jsonl"),
                                          "--host-label", self.placement["hosts"]["coordinator"]],
                                 stdout=subprocess.PIPE, stdin=subprocess.PIPE, text=True, encoding="utf-8",
                                 cwd=str(HERE))
            self.procs.append(p)
            p.stdin.write(json.dumps({"recipient": sc.format_addr(self.addrs["recipient"]), "ids": t["ids"],
                                      "lease": c_lease, "tick_ms": scen["tick_ms"],
                                      "items": RC.client_items(scen, pb, side)}) + "\n")
            p.stdin.flush()
            RC._read_ready(p, "client")
            clients[side] = p
        self.j.write("block_sent", run_id=rid0, block=name, message_sha256=sc.sha256_text(pb["block_line"]))
        r = sc.call_line(self.addrs["meter"], pb["block_line"], timeout=10.0)
        if not r or r.get("status") != "ready" or r.get("run_id") != rid0 or r.get("block") != name:
            raise RuntimeError(f"meter not ready: {r}")
        self.j.write("meter_ready", reply_status=r["status"], run_id=r["run_id"], block=r["block"],
                     meter_clock_id=r.get("clock_id"), ready_ns=r.get("ready_ns"))
        first_sent = None
        for side in pb["open_order"]:
            t = pb["tasks"][side]
            if first_sent is not None:
                sc.sleep_until_perf(first_sent + stagger_ns)
            sent = self.j.write("open_sent", **t["ids"], message_sha256=sc.sha256_text(t["open_line"]))
            if first_sent is None:
                first_sent = sent["perf_ns"]
            r = sc.call_line(self.addrs["recipient"], t["open_line"], timeout=5.0)
            if not r or r.get("status") != 200:
                raise RuntimeError(f"open refused: {r}")
            self.j.write("open_confirmed", reply_status=r["status"], **{k: r.get(k) for k in ad.TASK_IDS},
                         recipient_clock_id=r.get("clock_id"), open_mono_ns=r.get("open_mono_ns"))
            clients[side].stdin.write("GO\n")
            clients[side].stdin.flush()
        self.j.write("clients_go", run_id=rid0, block=name)
        waiters = [threading.Thread(target=self.await_coverage, args=(pb["tasks"][s]["ids"],), daemon=True)
                   for s in SIDES]
        for th in waiters:
            th.start()
        self.current = (pb, [clients[s] for s in SIDES], waiters)
        for th in waiters:
            th.join(timeout=sc.DEADLINE_MS / 1000 + 10)
        self.j.write("session_check_sent", run_id=rid0, block=name)
        try:
            r = self.call("meter", {"type": "session_check", "run_id": rid0, "block": name})
            status = (r or {}).get("status")
        except OSError as exc:
            r, status = None, f"connection:{type(exc).__name__}"
        self.j.write("session_check_reply", reply_status=status, run_id=rid0, block=name,
                     meter_clock_id=(r or {}).get("clock_id"), check_seq=(r or {}).get("check_seq"),
                     in_window=(r or {}).get("in_window"))
        probe_id = uuid.uuid4().hex
        self.j.write("alive_sent", run_id=rid0, block=name, probe_id=probe_id)
        try:
            r = self.call("recipient", {"type": "alive", "run_id": rid0, "block": name, "probe_id": probe_id},
                          timeout=2.0)
            alive = {"reply_status": (r or {}).get("status"), "recipient_clock_id": (r or {}).get("clock_id"),
                     "probe_id": (r or {}).get("probe_id"), "alive_seq": (r or {}).get("alive_seq")}
        except OSError as exc:
            alive = {"reply_status": f"connection:{type(exc).__name__}", "recipient_clock_id": None,
                     "probe_id": None, "alive_seq": None}
        self.j.write("alive_reply", run_id=rid0, block=name, **alive)
        for side in SIDES:
            p = clients[side]
            p.wait(timeout=60)
            cut = self.client_cut(rid0, name, pb["tasks"][side]["ids"]["task"], p)
            (confirmed if cut["event"] == "client_cut" else unconfirmed).append(("client", cut))
        try:
            r = self.call("meter", {"type": "await_block_end", "run_id": rid0, "block": name,
                                    "timeout_ms": self.window_ms + 10_000}, timeout=self.window_ms / 1000 + 15)
            status = (r or {}).get("status")
        except OSError as exc:
            r, status = None, f"connection:{type(exc).__name__}"
        self.j.write("meter_session_end", reply_status=status, run_id=rid0, block=name,
                     meter_clock_id=(r or {}).get("clock_id"),
                     close_seq=(r or {}).get("close_seq") if status == "done" else None)
        acks, missing = self.cut_round(rid0, name)
        confirmed += [(x["node_role"], x) for x in acks]
        unconfirmed += [(x["node_role"], x) for x in missing]
        end, b_coord = self.j.write_boundary("block_end", run_id=rid0, block=name)
        self.current = None
        self.write_block_file(pb, end, b_coord, confirmed, unconfirmed)
        return recipient_clock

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


# ------------------------------------------------------------------ expectations

def _views(ev):
    tasks = {(t["control"], t["label"]): t["state"] for t in ev["v36"]["tasks"]}
    blocks = {b["control"]: b for b in ev["v36"]["blocks"]}
    layout = {x["control"]: x for x in ev["v36"]["layout"]}
    comp = {(r["control"], r["label"]): r for r in ev["v36"]["comparison"]["rows"]}
    return tasks, blocks, layout, comp


TASK_GETTERS = {
    "outcome": lambda s: s["outcome"],
    "goal": lambda s: s["goal"],
    "reconciliation": lambda s: s["reconciliation"],
    "parts_matching": lambda s: s["parts_matching"],
    "failed_conditions": lambda s: s["failed_conditions"],
    "deadline_covered": lambda s: s["deadline_covered"],
    "coordinator_confirmation": lambda s: s["coordinator_confirmation"],
    "third_part_class": lambda s: s["third_part_class"],
}


def secondary_comparison(ev, baseline: str, label: str) -> list[dict]:
    """Every task of the given label against the same label of the baseline block (same schedule in every block)."""
    tasks, _, _, _ = _views(ev)
    ref = tasks.get((baseline, label))
    out = []
    for (control, lab), st in sorted(tasks.items(), key=lambda x: x[0]):
        if lab != label or control == baseline or ref is None:
            continue
        c = V.compare_states(st, ref)
        out.append({"control": control, "label": label, "against": baseline, "identical": c["identical"],
                    "of": c["of"], "differing": c["differing"], "max_abs_time_delta_ns": c["max_abs_time_delta_ns"]})
    return out


def check_expectations(ev: dict, exp: dict) -> list[dict]:
    checks = []

    def add(block, name, expected, got):
        checks.append({"block": block, "check": name, "expected": expected, "got": got, "ok": expected == got})

    run = exp["run"]
    add("run", "base integrity accepted", run["base_integrity_accepted"], ev["integrity"]["accepted"])
    add("run", "integrity of version 3.6 accepted", run["integrity_v36_accepted"], ev["integrity_v36"]["accepted"])
    add("run", "failures of version 3.6 (control, kind)", run["v36_failures"],
        sorted([[next((x["control"] for x in ev["v36"]["layout"] if x["block"] == f["block"]), "run"), f["kind"]]
                for f in ev["v36"]["failures"]]))
    add("run", "comparison tolerance (ns)", exp["time_tolerance_ns"], ev["v36"]["comparison"]["tolerance_ns"])
    for k, v in run.get("identifiers", {}).items():
        add("run", f"identifiers: {k}", v, ev["v36"]["identifiers"].get(k))
    tasks, blocks, layout, comp = _views(ev)
    for control, want in exp["blocks"].items():
        if control not in blocks:
            add(control, "block present in the recount", True, False)
            continue
        b, lay = blocks[control], layout[control]
        add(control, "session layout verified", [want["session_layout"], "verified"], [lay["session_layout"], lay["status"]])
        if "reference_control" in want:
            add(control, "reference block", want["reference_control"], lay["reference_control"])
        for name in ("pair_outcome", "overlap", "planned_norm"):
            if name in want:
                add(control, f"{name} (rules of 3.4)", want[name], b[name])
        rc = b["recipient_clock"]
        for name in ("overlap_on_recipient_clock", "separate_completion", "first_completed"):
            if name in want:
                got = rc.get({"overlap_on_recipient_clock": "overlap"}.get(name, name))
                add(control, f"recipient clock: {name}", want[name], got)
        if "completion_gap_min_ns" in want:
            g = rc.get("completion_gap_ns")
            add(control, f"recipient clock: completion gap >= {want['completion_gap_min_ns']} ns", True,
                g is not None and g >= want["completion_gap_min_ns"])
        # second stored run (staggered opens); absent from expected_v36.json, so the checks of the first run are unchanged
        for name in ("first_opened", "first_deadline_covered", "deadline_heartbeats_separate", "interval_kind"):
            if name in want:
                add(control, f"recipient clock: {name}", want[name], rc.get(name))
        for label, fields in want.get("inside_neighbour_interval", {}).items():
            got = (rc.get("inside_neighbour_interval") or {}).get(label) or {}
            for f, v in fields.items():
                add(control, f"recipient clock: {f} of {label} inside the neighbour's interval", v, got.get(f))
        for name, field in (("open_gap_min_ns", "open_gap_ns"), ("deadline_covered_gap_min_ns", "deadline_covered_gap_ns")):
            if name in want:
                g = rc.get(field)
                add(control, f"recipient clock: {field} >= {want[name]} ns", True, g is not None and g >= want[name])
        if "faults" in want:
            add(control, "declared faults (kind, task)", want["faults"], [[x["kind"], x["task_label"]] for x in b["faults"]])
        for label, fields in want.get("tasks", {}).items():
            st = tasks.get((control, label))
            for name, value in fields.items():
                add(control, f"{label}: {name}", value, None if st is None else TASK_GETTERS[name](st))
        for label, diff in want.get("differences_from_reference", {}).items():
            row = comp.get((control, label))
            add(control, f"{label}: fields differing from {want.get('reference_control')}", diff,
                None if row is None else row["differing"])
    sec = exp.get("secondary")
    if sec:
        got = secondary_comparison(ev, sec["baseline"], sec["label"])
        for row in got:
            add(row["control"], f"{row['label']}: fields differing from {row['label']} of {row['against']}",
                sec["differences"].get(row["control"], []), row["differing"])
    return checks


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("evidence_dir")
    ap.add_argument("--only", help="comma-separated control names")
    ap.add_argument("--set", choices=sorted(SETS), default="first",
                    help="first: scenario_v36.json and expected_v36.json; staggered: the second run with staggered "
                         "opens (scenario_v36_staggered.json, expected_v36_staggered.json)")
    a = ap.parse_args(argv)
    out = Path(a.evidence_dir).resolve()
    if out.exists():
        print(f"REFUSED: evidence directory exists: {out.name}", file=sys.stderr)
        return 2
    scenario_name, expected_name = SETS[a.set]
    raw = (HERE / scenario_name).read_bytes()
    exp_raw = (HERE / expected_name).read_bytes()
    scen = json.loads(raw.decode("utf-8"))
    only = set(a.only.split(",")) if a.only else None
    if only and not only <= {b["control"] for b in scen["blocks"]}:
        print("REFUSED: unknown control in --only", file=sys.stderr)
        return 2
    # this process only: the version-3.4 programs write stand-v3.6, the wire checks follow the rule of 3.6, block
    # files are recounted by the base module of 3.6
    sc.FORMAT = V.FORMAT_V36
    ad36.install()
    RC.PY = BASE_PY + [str(HERE / "as_v36.py")]
    RC.E = V.M
    run_id, plan = build_plan(scen, RC.uid(), only)
    out.mkdir(parents=False)
    (out / "journals").mkdir()
    (out / "scenario.json").write_bytes(raw)
    (out / "expected.json").write_bytes(exp_raw)
    co = Coordinator36(out, scen, raw, run_id, exp_raw, only)
    ok_run = False
    try:
        co.declare(plan)
        co.start_nodes()
        for role in ("service", "meter"):
            co.hello(role)
        clock = co.hello("recipient")
        for pb in plan:
            clock = co.run_block(pb, clock)
        co.stop_nodes()
        ok_run = True
    finally:
        if not ok_run:
            co.cleanup()
        co.seal_and_end(ok_run)
        co.j.close()
    r = subprocess.run(BASE_PY + [str(HERE / "evaluate_v36.py"), str(out), "--out", str(out / "evaluation.json")],
                       cwd=str(HERE))
    if r.returncode not in (0, 3):
        print("evaluate_v36.py refused the journals", file=sys.stderr)
        return 1
    ev = json.loads((out / "evaluation.json").read_text(encoding="utf-8"))
    exp = json.loads(exp_raw.decode("utf-8"))
    if only:
        exp = {**exp, "blocks": {k: v for k, v in exp["blocks"].items() if k in only}, "secondary": None,
               "run": {k: v for k, v in exp["run"].items() if k != "identifiers"}}
    checks = check_expectations(ev, exp)
    ok = bool(checks) and all(c["ok"] for c in checks)
    with open(out / "expectations.json", "x", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps({"evidence_kind": ev["evidence_kind"], "expected_sha256": sha(exp_raw),
                            "evaluate_v36_exit": r.returncode, "all_reproduced": ok, "checks": checks,
                            "secondary_comparison": secondary_comparison(ev, exp["secondary"]["baseline"],
                                                                         exp["secondary"]["label"])
                            if exp.get("secondary") else None},
                           ensure_ascii=False, indent=1) + "\n")
    for c in checks:
        print(("OK  " if c["ok"] else "FAIL") + f" {c['block']}: {c['check']}: expected {c['expected']} got {c['got']}")
    print(f"{sum(c['ok'] for c in checks)}/{len(checks)} expectation checks reproduced")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
