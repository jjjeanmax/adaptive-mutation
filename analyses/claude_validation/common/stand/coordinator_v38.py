"""Coordinator of pilot 76, format stand-v3.8: the triples of a plan (plan_v38.py), one run per triple.

    python -X utf8 -B coordinator_v38.py <new evidence dir> --plan PLAN.json --run-kind trial|main|test
        [--triples 3,17] [--estimator-root MAIN --estimator-python PY]

Evidence kind: проверка программ на одном компьютере через 127.0.0.1, не опыт.  Local run only (127.0.0.1, placement
local-loopback, mode controls-3500); harmless tasks (three parts of text to a recipient on this computer); no node,
no external action.  The evidence directory must not exist; it receives plan.json (byte copy), runs.json (an index) and
one run directory triple-NN per triple, each with plan.json, journals/, loop/, background/ and blocks/.

One run per triple (a decision of this version, README_v38.md, sec. 10): the recipient (recipient_v38), the delivery
service (service_v38), the load meter of 3.4 (node_v3.py through as_v38.py), the executor (executor_v38), the
forecaster (forecaster_v38) and the controller (controller_v38) start for the triple and stop after it; the three
blocks of the triple run in the order of the modes of the plan.  The preliminary row of a block file is recounted
from the received segments of blocks 1..b of its run, and that recount grows with the square of the number of blocks
of the run (README_v38.md, sec. 10), so a run holds three blocks.

Closed table (coordinator.jsonl, before any measurement): run_start (plan file and SHA-256, stage, run kind, execute,
triple), declare_mode (3.4), and per block declare_block (3.4 fields; session_layout shared; triple, position, mode,
policy, cell, state of B, rate, package order, target side of the forecast), per task declare (3.4 fields; side
regular for A, additional for B; the opaque key of the task in the block; its template) and declare_background (the
identifiers, rate and duration of the background client of the block).  Nothing of this reaches a node except the
wire messages; the package of the controller holds keys only.

One block (the sequence of 3.4, run_controls_v3.Coordinator.run_block, with the pilot's additions):
  [stage 2 with the bridge: estimator_prepare_sent, prepare to the controller (one process of the estimator for the
  block, its ready line awaited), estimator_prepare_reply] -> block_start -> the background client (background_v38,
  the block's rate) READY, GO, background_go -> the clients A and B (client_v38 with their templates) READY -> at
  least lead_ms after background_go: block to the meter, meter_ready -> the two opens in the plan's opening order
  (open_sent, open_confirmed) -> clock_start_sent, clock_start to the recipient (the origin of the registration of the
  lines of the block on the recipient's clock, PILOT132.md, item 2), clock_start_reply -> per client go_sent (the five
  keys of its task, written just before GO is sent to it), GO -> clients_go (evaluate_v38 checks that the
  clock_start_reply of the block precedes every go_sent and clients_go) -> 800 ms after clients_go, in its own
  thread: decide_sent, decide to the controller (policy of the
  block's mode, stage, execute, the tasks with their keys in the plan's package order; stage 1: diagnostic_reference
  from the closed plan, reference_v38.planned_reference), decide_reply -> await_coverage of both tasks (recipient
  deadline_covered; coverage_confirmed) -> session_check, liveness probe, client cuts, end of the meter's session ->
  the background client's end (background_cut) -> cut round (recipient, meter, service) -> block_end -> block file.
In a trial run (--run-kind trial) the controller records every decision and executes none (execute false).

The estimator of stage 2 (Codex message 78; PILOT132.md; estimator_v38).  A plan of stage 2 is accepted for a trial
or a main run only with the bridge: --estimator-root (a checkout of main with pilot132.py and the frozen closure of
live96.py; every file is checked against freeze76.json and the pinned SHA-256 of pilot132.py) and --estimator-python
(the interpreter of the estimator, with numpy and scikit-learn).  The coordinator makes one verified copy in a new
temporary directory outside the evidence directory, gives it to the controller of every run (--estimator-copy,
--estimator-python), records estimator_declared (program, SHA-256, SHA-256 of the manifest of the copy, number of
files, version of the interpreter and of its packages: the passport of the series) and removes the copy at the end.
A test run of stage 2 may go without the bridge (every label 'нет', estimator_not_configured).  The bridge is refused
for a plan of stage 1.

Block file (blocks/block-NNN.json, schema stand-block/2 of final75): written once at block_end and never changed; the
row is issued by the rule prefix-variant1-74 (Codex message 78) on the available prefix: the received segments of
blocks 1..b (segments75.assemble), recounted by segments75.Fix on the base loaded by prefix74.load(base_v38, (S5, S4),
segments75.H): final73, prefix74 and segments75 are imported, not changed.  The file names the program evaluate_v3.py,
the loader base_v38.load_base and the SHA-256 of both; the row of prefix-3.4 (one pass) is kept apart under
historical_reconciliation, for the historical reconciliation only, never issued; the outcome of a closed block is not
revised because of a later block.  The fields coordinator, sources, unconfirmed and keys are those of the block file
of 3.4 (segments75.assemble reads them for the next blocks).  A failure of the file is recorded (block_file status
failed) and the run goes on, as in 3.4.

Exit 0 only if every selected triple ran to its end.  A stage-2 plan is refused for trial and main runs without the
bridge to the estimator.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
for _p in (HERE, HERE / "final73", HERE / "final74", HERE / "final75"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))
import adapter_v3 as ad  # noqa: E402
import adapter_v36 as ad36  # noqa: E402
import base_v38 as B38  # noqa: E402
import client_v38 as CL  # noqa: E402
import controller_v38 as CT  # noqa: E402  (make_prepare)
import estimator_v38 as ES  # noqa: E402  (check_tree, prepare_copy, environment)
import evaluate_v3 as E  # noqa: E402
import final73 as F73  # noqa: E402  (imported read-only)
import plan_v38 as PL  # noqa: E402
import prefix74 as P74  # noqa: E402  (imported read-only)
import recipient_v38 as RV  # noqa: E402  (make_clock_start)
import reference_v38 as REF  # noqa: E402
import run_controls_v3 as RC  # noqa: E402  (Coordinator of 3.4: store, fetch, client_cut, cut_round, seal; unchanged)
import segments75 as S75  # noqa: E402  (imported read-only)
import stand_common_v3 as sc  # noqa: E402

FORMAT_V38 = "stand-v3.8"
MODE = "controls-3500"
PY = [sys.executable, "-X", "utf8", "-B"]
SIDES = RC.SIDES                       # ("regular", "additional"): A is regular, B is additional
SIDE_OF = {"A": "regular", "B": "additional"}
OPERATION_TYPE = "deliver-3-parts"
SCHEMA = "stand-block/2"
SCHEMA_NOTE = ("block file of the coordinator of stand-v3.8 (schema stand-block/2 of final75), written once at "
               "block_end: the row issued by prefix-variant1-74 on the received segments of blocks 1..b (Codex message "
               "78), the exact inputs (every received segment with its byte range, SHA-256 and chain digests; "
               "inputs_sha256 over their canonical JSON), failures ordered deterministically, the order of detection "
               "apart (detection_log), the program and the loader of the recount with their SHA-256, the row of "
               "prefix-3.4 apart for the historical reconciliation only; the fields coordinator, sources, unconfirmed "
               "and keys of the block file of 3.4")
ISSUE = ("the row is the preliminary decision of the block at its block_end, by prefix-variant1-74 on the received "
         "segments of blocks 1..b of this run; it is never revised because of a later block (Codex message 78); the "
         "one-pass rule prefix-3.4 is not used for the issue")
HISTORICAL = ("the row of prefix-3.4 (one pass of the base's prefix rule) on the same inputs, kept for the historical "
              "reconciliation only (Codex message 78); never issued")
RECOUNT_MODULE = ("base_v38.load_base with final73.SUBST73, prefix74.S5 and prefix74.S4 (prefix74.load; identity "
                  "orders, tasks then overlap); segments75.assemble and segments75.Fix imported unchanged")
REPLY_TIMEOUT_S = 15.0
PREPARE_TIMEOUT_S = ES.READY_TIMEOUT_S + 30
EVIDENCE = "проверка программ на одном компьютере через 127.0.0.1, не опыт"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def uid() -> str:
    return CL.uid()


def child_env() -> dict:
    env = {k: v for k, v in os.environ.items() if k not in ("STAND_BIND", "STAND_SERVICE_ADDR", "STAND_HOST_LABEL")}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


_M38 = {}


def module38():
    """The base for stand-v3.8 with the substitutions of 73 and 74 (prefix74.load; hooks of segments75)."""
    if "m" not in _M38:
        _M38["m"] = P74.load(B38, (P74.S5, P74.S4), S75.H)
    return _M38["m"]


# ------------------------------------------------------------------ the block file (pure, tested on stored runs)

def block_file_v2(files: dict, order: int, block: str, core: dict, mod, loader: tuple, meta: dict) -> dict:
    """The block file of schema stand-block/2 for block `block` of order `order`: files are the received files under
    blocks/ (path -> bytes; the files of blocks 1..order-1 and the segments of blocks 1..order); core holds the fields
    coordinator, sources, unconfirmed and keys of this block (as in the block file of 3.4); mod is the base loaded by
    prefix74.load with the hooks of segments75; loader = (name, SHA-256 of its program); meta: run_id, control,
    stand_version, evidence_kind, placement."""
    files = dict(files)
    head = {"run_id": meta["run_id"], "block": block, "control": meta["control"], "order": order}
    files[f"blocks/block-{order:03d}.json"] = json.dumps({**head, **core}, sort_keys=True).encode("utf-8")
    asm = S75.assemble(files, order)
    old = v1 = None
    try:
        fx = S75.Fix(mod, asm["parsed"])
        rr = S75.rule_rows(fx, block)
        old, v1 = rr[S75.RULE_34], rr[S75.RULE_V1]
        row = S75.sort_failures(v1["row"])
        error = None
    except Exception as exc:                         # recorded in the file, as a failed recount of 3.4
        row, error = {"status": "recount_failed", "error": type(exc).__name__}, f"{type(exc).__name__}: {exc}"
    if row is None:
        row = {"status": "no_row", "error": "the recount gives no row of this block"}
    hist = None
    if old is not None and v1 is not None:
        o = S75.sort_failures(old["row"])
        hist = {"note": HISTORICAL, "rule_id": S75.RULE_34, "rule": S75.RULE_IDS[S75.RULE_34], "row": o,
                "row_sha256": S75.canon_sha(o), "detection_log": S75.detection_log(old["row"]),
                "tainted": old["tainted"], "tasks_in_prefix": S75.tasks_brief(old["tasks"]),
                "difference_of_rules": {
                    "fields": S75.fields_differing(o, row),
                    "pair_outcome": None if (o or {}).get("pair_outcome_prefix") == row.get("pair_outcome_prefix")
                    else [(o or {}).get("pair_outcome_prefix"), row.get("pair_outcome_prefix")],
                    "tasks": P74.task_diffs(old["tasks"], v1["tasks"], ("outcome", "reason_code"))}}
    name, loader_sha = loader
    return {"schema": SCHEMA, "schema_note": SCHEMA_NOTE, "stand_version": meta["stand_version"],
            "journal_format": S75.journal_format(asm["parsed"]),
            "rule_id": S75.RULE_V1, "rule": S75.RULE_IDS[S75.RULE_V1], "rule_ids": sorted(S75.RULE_IDS),
            "issue": ISSUE,
            "rule_program": {"program": B38.BASE_PROGRAM, "sha256": B38.BASE_SHA256, "loader": name,
                             "loader_sha256": loader_sha, "recount_module": RECOUNT_MODULE,
                             "imports_read_only": {"final73.py": F73.program_sha256(),
                                                   "prefix74.py": P74.program_sha256(),
                                                   "segments75.py": S75.program_sha256()}},
            "run_id": meta["run_id"], "block": block, "control": meta["control"], "order": order,
            "label": "предварительно", "evidence_kind": meta["evidence_kind"],
            "input_label": "received_segments" if not asm["problems"] else "received_segments_unverified",
            "inputs": asm["inputs"], "inputs_sha256": S75.inputs_sha256(asm["inputs"]),
            "inputs_problems": asm["problems"], "archive": asm["archive_summary"],
            "row": row, "row_sha256": S75.canon_sha(row), "failure_order": S75.FAILURE_ORDER,
            "detection_log": S75.detection_log(v1["row"]) if v1 is not None else {},
            "tainted": None if v1 is None else v1["tainted"], "applied": None if v1 is None else v1["applied"],
            "fixpoint_pass": None if v1 is None else v1["fixpoint_pass"],
            "tasks_in_prefix": None if v1 is None else S75.tasks_brief(v1["tasks"]),
            "recount_error": error, "historical_reconciliation": hist,
            "clock_sources": json.loads(json.dumps(mod.clock_sources(asm["parsed"], meta["placement"]))),
            **core}


# ------------------------------------------------------------------ one run (one triple)

class Coordinator38(RC.Coordinator):
    def __init__(self, out: Path, plan: dict, plan_raw: bytes, triple: dict, run_kind: str, estimator=None):
        placement = {"deployment": "local-loopback", "hosts": {r: sc.LOOPBACK_LABEL for r in sc.PLACEMENT_ROLES}}
        self.out, self.scen, self.remote, self.only = out, {"operation_type": OPERATION_TYPE}, False, None
        self.placement = placement
        self.mode = MODE
        self.window_ms = sc.MODES[MODE]
        self.jdir, self.ldir, self.bgdir = out / "journals", out / "loop", out / "background"
        self.plan, self.triple, self.run_kind = plan, triple, run_kind
        self.stage, self.execute = plan["stage"], run_kind != "trial"
        self.params = plan["parameters"]
        self.run_id = uid()
        self.j = sc.Journal(self.jdir / "coordinator.jsonl", "coordinator", self.mode,
                            host_label=placement["hosts"]["coordinator"])
        self.j.write("run_start", run_id=self.run_id, scenario_id="pilot76-plan-v38", scenario_sha256=sha(plan_raw),
                     deployment="local", only=None, wire56_sha256=None, placement=placement, plan_file="plan.json",
                     plan_sha256=sha(plan_raw), stage=self.stage, run_kind=run_kind, execute=self.execute,
                     triple=triple["triple"])
        self.addrs, self.loop_addrs = {}, {}
        self.procs, self.pids, self.children = [], {}, []
        self.blocks_dir = out / "blocks"
        self.assembled, self.chain_of = {}, {}
        self.current = None
        self.decisions = {}
        self.estimator = estimator          # stage 2: {"copy", "python", "declared"} of the bridge, or None

    # ---- the closed table
    def build(self) -> list:
        """The blocks of the triple in the order of its modes: identifiers, keys, lines, parts, background client."""
        t = self.triple
        out = []
        for pb in sorted((b for b in self.plan["blocks"] if b["triple"] == t["triple"]), key=lambda b: b["position"]):
            block, session = uid(), uid()
            tasks = {}
            for s, tmpl in (("A", "A"), ("B", f"B_{t['b_state']}")):
                ids = {"run_id": self.run_id, "block": block, "session": session, "task": uid(), "operation": uid()}
                payloads = CL.new_payloads(ids)
                tasks[SIDE_OF[s]] = {"ids": ids, "request_ids": [uid() for _ in range(ad.PLANNED_PER_TASK)],
                                     "lease": uid(), "key": uid(), "template": tmpl, "payloads": payloads,
                                     "digests": {n: sc.sha256_text(payloads[n]) for n in (1, 2, 3)}}
            open_order = [SIDE_OF[s] for s in t["open_order"]]
            package_order = [SIDE_OF[s] for s in t["package_order"]]
            tasks_order = list(open_order)
            bmsg = ad.make_block(self.run_id, block, [{**tasks[s]["ids"], "operation_type": OPERATION_TYPE,
                                                        "request_ids": tasks[s]["request_ids"]} for s in tasks_order],
                                 self.window_ms)
            opens = []
            for s in SIDES:
                tasks[s]["open_line"] = sc.dumps_line(ad.make_open(tasks[s]["ids"], OPERATION_TYPE, tasks[s]["lease"]))
                opens.append(json.loads(tasks[s]["open_line"]))
            why = ad36.check_exchange(bmsg, opens, self.window_ms, OPERATION_TYPE)
            if why:
                raise RuntimeError(f"block {pb['control']}: the exchange of 3.6 is refused: {why}")
            bg_ids = {"run_id": self.run_id, "block": block, "session": uid(), "task": uid(), "operation": uid()}
            bg_spec = {"ids": bg_ids, "rate_per_s": t["rate_per_s"],
                       "duration_ms": self.params["background_duration_ms"], "timeout_ms": 1000}
            out.append({"control": pb["control"], "order": pb["position"], "block": block, "plan_block": pb,
                        "tasks": tasks, "tasks_order": tasks_order, "open_order": open_order,
                        "package_order": package_order, "block_line": sc.dumps_line(bmsg), "bg_spec": bg_spec,
                        "bg_spec_sha256": sha(json.dumps(bg_spec, sort_keys=True, ensure_ascii=False).encode("utf-8"))})
        return out

    def declare(self, blocks):
        self.j.write("declare_mode", window_ns=self.window_ms * 1_000_000, deadline_ns=sc.DEADLINE_MS * 1_000_000,
                     period_ns=sc.PERIOD_MS * 1_000_000, window_slots=ad.window_slots(self.window_ms, sc.PERIOD_MS),
                     planned_slots=list(sc.PLANNED_SLOTS), norm_ns=sc.NORM_MS * 1_000_000,
                     gap_ns=sc.GAP_MS * 1_000_000)
        t = self.triple
        for pb in blocks:
            p = pb["plan_block"]
            self.j.write("declare_block", run_id=self.run_id, block=pb["block"], control=pb["control"],
                         order=pb["order"], tasks_order=pb["tasks_order"], open_order=pb["open_order"],
                         block_message_sha256=sc.sha256_text(pb["block_line"]), session_layout="shared",
                         reference_control=None, triple=t["triple"], position=p["position"], pilot_mode=p["mode"],
                         policy=p["policy"], cell=t["cell"], b_state=t["b_state"], rate=t["rate"],
                         rate_per_s=t["rate_per_s"], package_order=pb["package_order"], target_side=t["target_side"])
            for s in SIDES:
                x = pb["tasks"][s]
                self.j.write("declare", **x["ids"], side=s, operation_type=OPERATION_TYPE,
                             parts=[{"part": n, "sha256": x["digests"][n]} for n in (1, 2, 3)],
                             request_ids=x["request_ids"], open_message_sha256=sc.sha256_text(x["open_line"]),
                             key=x["key"], template=x["template"])
            self.j.write("declare_background", **pb["bg_spec"]["ids"], rate_per_s=pb["bg_spec"]["rate_per_s"],
                         duration_ms=pb["bg_spec"]["duration_ms"], lead_ms=self.params["lead_ms"],
                         spec_sha256=pb["bg_spec_sha256"])

    # ---- processes
    def spawn(self, role, script, args, stdin=subprocess.DEVNULL):
        p = subprocess.Popen(PY + [str(HERE / script), *map(str, args)], stdout=subprocess.PIPE, stdin=stdin,
                             text=True, encoding="utf-8", cwd=str(self.out), env=child_env())
        self.procs.append(p)
        self.children.append((role, p))
        return p

    def server(self, role, script, args):
        p = self.spawn(role, script, args)
        return (sc.LOCAL_HOST, RC._read_ready(p, role))

    def start_nodes(self):
        lab = ["--host-label", sc.LOOPBACK_LABEL]
        self.addrs["service"] = self.server("service", "service_v38.py",
                                            ["--mode", self.mode, "--journal-dir", self.jdir, *lab])
        self.addrs["meter"] = self.server("meter", "as_v38.py", ["node_v3.py", "--role", "meter", "--mode", self.mode,
                                                                 "--journal-dir", self.jdir, *lab, "--service",
                                                                 sc.format_addr(self.addrs["service"])])
        self.addrs["recipient"] = self.server("recipient", "recipient_v38.py",
                                              ["--mode", self.mode, "--journal-dir", self.jdir, *lab])
        self.loop_addrs["executor"] = self.server("executor", "executor_v38.py", [
            "--mode", self.mode, "--journal-dir", self.ldir, "--recipient", sc.format_addr(self.addrs["recipient"])])
        self.loop_addrs["forecaster"] = self.server("forecaster", "forecaster_v38.py", [
            "--mode", self.mode, "--journal-dir", self.ldir, "--service", sc.format_addr(self.addrs["service"]),
            "--capacity", self.params["capacity_accepts"], "--interval-rule",
            json.dumps(self.params["interval_rule"], sort_keys=True)])
        bridge = [] if self.estimator is None else ["--estimator-copy", self.estimator["copy"],
                                                    "--estimator-python", self.estimator["python"]]
        self.loop_addrs["controller"] = self.server("controller", "controller_v38.py", [
            "--mode", self.mode, "--journal-dir", self.ldir, "--stage", self.stage,
            "--recipient", sc.format_addr(self.addrs["recipient"]),
            "--forecaster", sc.format_addr(self.loop_addrs["forecaster"]),
            "--executor", sc.format_addr(self.loop_addrs["executor"]), *bridge])

    def loop_hellos(self):
        for role in ("executor", "forecaster", "controller"):
            r = sc.call(self.loop_addrs[role], {"type": "hello"})
            if not r or r.get("role") != role or r.get("format") != FORMAT_V38 or r.get("mode") != self.mode:
                raise RuntimeError(f"{role} did not answer hello in format {FORMAT_V38} and mode {self.mode}")
            self.j.write("loop_hello", node_role=role, node_clock_id=r["clock_id"], python=r["python"],
                         node_mode=r["mode"], perf_resolution_ns=r["clocks"]["perf_counter"]["resolution_ns"],
                         monotonic_resolution_ns=r["clocks"]["monotonic"]["resolution_ns"],
                         host_label=r["host_label"], clock_source=r["clock_source"])
        if self.estimator is not None:
            self.j.write("estimator_declared", **self.estimator["declared"])

    def prepare_estimator(self, pb) -> None:
        """Stage 2 with the bridge, before block_start: one process of the estimator for the block, ready."""
        if self.estimator is None:
            return
        rid0, name = self.run_id, pb["block"]
        self.j.write("estimator_prepare_sent", run_id=rid0, block=name)
        try:
            r = sc.call(self.loop_addrs["controller"], CT.make_prepare(rid0, name), timeout=PREPARE_TIMEOUT_S) or {}
            status = r.get("status")
        except (OSError, ValueError) as exc:
            r, status = {}, f"connection:{type(exc).__name__}"
        self.j.write("estimator_prepare_reply", run_id=rid0, block=name, reply_status=status,
                     controller_clock_id=r.get("clock_id") if type(r.get("clock_id")) is str else None,
                     ready=r.get("ready") if type(r.get("ready")) is bool else None,
                     reason=r.get("reason") if type(r.get("reason")) is str else None)

    def start_clock(self, pb) -> None:
        """The block start signal to the recipient (the origin of the registration of the lines), just before GO."""
        rid0, name, sid = self.run_id, pb["block"], uid()
        line = sc.dumps_line(RV.make_clock_start(rid0, name, sid))
        self.j.write("clock_start_sent", run_id=rid0, block=name, start_id=sid, message_sha256=sc.sha256_text(line))
        try:
            r = sc.call_line(self.addrs["recipient"], line, timeout=5.0) or {}
            status = r.get("status")
        except (OSError, ValueError) as exc:
            r, status = {}, f"connection:{type(exc).__name__}"
        self.j.write("clock_start_reply", run_id=rid0, block=name, start_id=sid, reply_status=status,
                     recipient_clock_id=r.get("clock_id") if type(r.get("clock_id")) is str else None,
                     clock_start_seq=r.get("clock_start_seq") if type(r.get("clock_start_seq")) is int else None)

    # ---- one block
    def start_background(self, pb):
        spec = {"service": sc.format_addr(self.addrs["service"]), **pb["bg_spec"]}
        p = self.spawn("background", "background_v38.py", [
            "--journal", self.bgdir / f"background-{pb['bg_spec']['ids']['task']}.jsonl", "--mode", self.mode,
            "--host-label", sc.LOOPBACK_LABEL], stdin=subprocess.PIPE)
        p.stdin.write(json.dumps(spec) + "\n")
        p.stdin.flush()
        RC._read_ready(p, "background client")
        return p

    def start_client(self, pb, side):
        x = pb["tasks"][side]
        spec = CL.spec_for(x["template"], sc.format_addr(self.addrs["recipient"]), x["ids"], x["lease"], x["payloads"])
        p = self.spawn(f"client {x['template']}", "client_v38.py", [
            "--journal", self.jdir / f"client-{x['ids']['task']}.jsonl", "--mode", self.mode, "--host-label",
            sc.LOOPBACK_LABEL], stdin=subprocess.PIPE)
        p.stdin.write(json.dumps(spec) + "\n")
        p.stdin.flush()
        RC._read_ready(p, "client")
        return p

    def run_block(self, pb, recipient_clock=None):
        rid0, name = self.run_id, pb["block"]
        self.prepare_estimator(pb)              # stage 2: before the clocks of the load start (PILOT132.md, item 1)
        self.j.write("block_start", run_id=rid0, block=name)
        confirmed, unconfirmed = [], []
        bg = self.start_background(pb)
        bg.stdin.write("GO\n")
        bg.stdin.flush()
        bg.stdin.close()
        t_bg = self.j.write("background_go", run_id=rid0, block=name, spec_sha256=pb["bg_spec_sha256"])["perf_ns"]
        clients = {s: self.start_client(pb, s) for s in SIDES}
        sc.sleep_until_perf(t_bg + int(self.params["lead_ms"]) * 1_000_000)
        self.j.write("block_sent", run_id=rid0, block=name, message_sha256=sc.sha256_text(pb["block_line"]))
        r = sc.call_line(self.addrs["meter"], pb["block_line"], timeout=10.0)
        if not r or r.get("status") != "ready" or r.get("run_id") != rid0 or r.get("block") != name:
            raise RuntimeError(f"meter not ready: {r}")
        self.j.write("meter_ready", reply_status=r["status"], run_id=r["run_id"], block=r["block"],
                     meter_clock_id=r.get("clock_id"), ready_ns=r.get("ready_ns"))
        for side in pb["open_order"]:
            x = pb["tasks"][side]
            self.j.write("open_sent", **x["ids"], message_sha256=sc.sha256_text(x["open_line"]))
            r = sc.call_line(self.addrs["recipient"], x["open_line"], timeout=5.0)
            if not r or r.get("status") != 200:
                raise RuntimeError(f"open refused: {r}")
            self.j.write("open_confirmed", reply_status=r["status"], **{k: r.get(k) for k in ad.TASK_IDS},
                         recipient_clock_id=r.get("clock_id"), open_mono_ns=r.get("open_mono_ns"))
        self.start_clock(pb)                    # the origin of the registration of the lines (PILOT132.md, item 2)
        for side in SIDES:
            self.j.write("go_sent", **pb["tasks"][side]["ids"])      # recorded before GO leaves (checked order)
            clients[side].stdin.write("GO\n")
            clients[side].stdin.flush()
        t_go = self.j.write("clients_go", run_id=rid0, block=name)["perf_ns"]
        dt = threading.Thread(target=self.run_decision, args=(pb, t_go), daemon=True)
        dt.start()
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
        probe_id = uid()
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
        self.background_cut(rid0, name, bg)
        dt.join(timeout=REPLY_TIMEOUT_S + 15)
        acks, missing = self.cut_round(rid0, name)
        confirmed += [(x["node_role"], x) for x in acks]
        unconfirmed += [(x["node_role"], x) for x in missing]
        end, b_coord = self.j.write_boundary("block_end", run_id=rid0, block=name)
        self.current = None
        self.write_block_file(pb, end, b_coord, confirmed, unconfirmed)
        return recipient_clock

    def background_cut(self, rid0, name, p):
        try:
            p.wait(timeout=60)
            tail = p.stdout.read() if p.stdout else ""
        except (OSError, ValueError, subprocess.TimeoutExpired):
            tail = ""
        done = [x for x in tail.splitlines() if x.startswith("DONE ")]
        try:
            rep = json.loads(done[-1][5:]) if done else None
        except ValueError:
            rep = None
        d = RC.digest_of(rep)
        if (type(rep) is dict and type(rep.get("clock_id")) is str and type(rep.get("last_seq")) is int
                and rep["last_seq"] >= 1 and d is not None):
            return self.j.write("background_cut", run_id=rid0, block=name, background_clock_id=rep["clock_id"],
                                last_seq=rep["last_seq"], **d)
        return self.j.write("background_cut_unconfirmed", run_id=rid0, block=name,
                            reason="no DONE line" if not done else "malformed DONE line")

    def decide_message(self, pb) -> dict:
        p = pb["plan_block"]
        order = pb["package_order"]
        ref = None
        if self.stage == 1:
            ref = {pb["tasks"][s]["key"]: REF.planned_reference(pb["tasks"][s]["template"]) for s in SIDES}
        return {"type": "decide", "run_id": self.run_id, "block": pb["block"], "policy": p["policy"],
                "stage": self.stage, "execute": self.execute,
                "tasks": [{"key": pb["tasks"][s]["key"], **{f: pb["tasks"][s]["ids"][f]
                                                            for f in ("session", "task", "operation")}}
                          for s in order],
                "diagnostic_reference": ref}

    def run_decision(self, pb, t_go):
        """800 ms after clients_go (PILOT76.md, sec. 2): decide to the controller; its reply is recorded."""
        rid0, name = self.run_id, pb["block"]
        try:
            sc.sleep_until_perf(t_go + self.plan["parameters"]["decide_after_clients_go_ms"] * 1_000_000)
            msg = self.decide_message(pb)
            line = sc.dumps_line(msg)
            self.j.write("decide_sent", run_id=rid0, block=name, policy=msg["policy"], stage=self.stage,
                         execute=self.execute, message_sha256=sc.sha256_text(line))
            try:
                r = sc.call_line(self.loop_addrs["controller"], line, timeout=REPLY_TIMEOUT_S) or {}
            except (OSError, ValueError) as exc:
                r = {"status": f"connection:{type(exc).__name__}"}
            ok = r.get("status") == "ok"
            self.decisions[name] = r
            self.j.write("decide_reply", run_id=rid0, block=name, reply_status=r.get("status"),
                         controller_clock_id=r.get("clock_id") if type(r.get("clock_id")) is str else None,
                         decision_id=r.get("decision_id") if ok and ad.opaque(r.get("decision_id")) else None,
                         package_sha256=r.get("package_sha256") if ok and type(r.get("package_sha256")) is str
                         and len(r["package_sha256"]) == 64 else None,
                         executed=r.get("executed") if ok and type(r.get("executed")) is bool else None,
                         actions=r.get("actions") if ok and type(r.get("actions")) is list else None)
        except ValueError:          # the coordinator journal was closed meanwhile (error path): nothing more
            pass

    # ---- the block file of version 2
    def write_block_file(self, pb, end: dict, b_coord: dict, confirmed: list, unconfirmed: list) -> None:
        rid0, name, order = self.run_id, pb["block"], pb["order"]
        rel = f"blocks/block-{order:03d}.json"
        before = (dict(self.assembled), dict(self.chain_of))
        try:
            self.blocks_dir.mkdir(exist_ok=True)
            bdir = self.blocks_dir / f"block-{order:03d}"
            bdir.mkdir()
            status, cseg, cbridge = self.store(bdir, "coordinator.jsonl", "coordinator", self.j.clock_id, b_coord)
            if status != "stored":
                raise RuntimeError(f"coordinator segment {status}")
            sources = []
            for role, r in confirmed:
                d = {k: r[k] for k in RC.DIGEST_FIELDS}
                if r["event"] == "cut_ack":
                    clock, seq, jname = r["node_clock_id"], r["cut_seq"], f"{r['node_clock_id']}.jsonl"
                else:
                    clock, seq, jname = r["client_clock_id"], r["last_seq"], f"client-{r['task']}.jsonl"
                status, seg, bridge = self.store(bdir, jname, role, clock, d)
                sources.append({"role": role, "clock_id": clock, "journal": jname, "confirmed_by": r["event"],
                                "confirmation_event_id": f"{r['clock_id']}:{r['seq']}", "boundary_seq": seq, **d,
                                "segment": seg, "segment_status": status, "bridge": bridge})
            sources.sort(key=lambda x: (x["role"], x["clock_id"]))
            cut_id = next((r["cut_id"] for _, r in confirmed + unconfirmed
                           if r["event"] in ("cut_ack", "cut_unconfirmed")), None)
            core = {"coordinator": {"clock_id": self.j.clock_id, "journal": "coordinator.jsonl",
                                    "block_end_seq": end["seq"], **b_coord, "segment": cseg, "bridge": cbridge},
                    "sources": sources,
                    "unconfirmed": [{"source": r["node_role"] if r["event"] == "cut_unconfirmed" else
                                     f"client of task {r['task']}", "event_id": f"{r['clock_id']}:{r['seq']}",
                                     "reason": r["reason"]} for _, r in unconfirmed],
                    "keys": {"cut_id": cut_id, "tasks": [
                        {"side": s, **{k: pb["tasks"][s]["ids"][k] for k in ("session", "task", "operation")},
                         "request_ids": list(pb["tasks"][s]["request_ids"])} for s in SIDES]}}
            files = E.read_blocks(self.out)
            doc = block_file_v2(files, order, name, core, module38(), (B38.LOADER, B38.program_sha256()),
                                {"run_id": rid0, "control": pb["control"], "stand_version": FORMAT_V38,
                                 "evidence_kind": E.evidence_kind(self.mode, self.placement),
                                 "placement": self.placement})
            data = (json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=1) + "\n").encode("utf-8")
            with open(self.out / rel, "xb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            self.j.write("block_file", run_id=rid0, block=name, file=rel, file_sha256=sha(data), status="written",
                         coordinator_from_bytes=b_coord["from_bytes"], coordinator_to_bytes=b_coord["to_bytes"],
                         coordinator_chain_sha256=b_coord["chain_sha256"])
        except Exception as exc:                 # recorded, never ends the run (as in 3.4)
            self.assembled, self.chain_of = before
            self.j.write("block_file", run_id=rid0, block=name, file=rel, file_sha256=None, status="failed",
                         coordinator_from_bytes=b_coord["from_bytes"], coordinator_to_bytes=b_coord["to_bytes"],
                         coordinator_chain_sha256=b_coord["chain_sha256"], reason=type(exc).__name__)

    # ---- end
    def stop_nodes(self):
        for role in ("controller", "forecaster", "executor"):
            try:
                sc.call(self.loop_addrs[role], {"type": "stop"}, timeout=5.0)
            except (OSError, KeyError, ValueError):
                pass
        for role in ("meter", "service", "recipient"):
            try:
                self.call(role, {"type": "stop"})
            except (OSError, KeyError, ValueError):
                pass
        for p in self.procs:
            if p.poll() is None:
                try:
                    p.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    pass

    def cleanup(self):
        """Error path only: stop the roles and kill every process of this run that is still running."""
        for role in ("controller", "forecaster", "executor"):
            try:
                sc.call(self.loop_addrs[role], {"type": "stop"}, timeout=2.0)
            except (OSError, KeyError, ValueError):
                pass
        for role in ("recipient", "meter", "service"):
            try:
                self.call(role, {"type": "stop"}, timeout=2.0)
            except (OSError, KeyError, ValueError):
                pass
        for p in self.procs:
            if p.poll() is None:
                p.kill()
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                pass

    def close_pipes(self):
        for p in self.procs:
            for f in (p.stdin, p.stdout):
                try:
                    if f is not None:
                        f.close()
                except OSError:
                    pass


def run_triple(rundir: Path, plan: dict, plan_raw: bytes, triple: dict, run_kind: str, estimator=None) -> dict:
    """One run: the three blocks of one triple with processes of their own."""
    rundir.mkdir()
    for d in ("journals", "loop", "background"):
        (rundir / d).mkdir()
    (rundir / "plan.json").write_bytes(plan_raw)
    co = Coordinator38(rundir, plan, plan_raw, triple, run_kind, estimator)
    ok_run, error = False, None
    blocks = []
    try:
        try:
            blocks = co.build()
            co.declare(blocks)
            co.start_nodes()
            for role in ("service", "meter", "recipient"):
                co.hello(role)
            co.loop_hellos()
            for pb in blocks:
                co.run_block(pb)
            co.stop_nodes()
            ok_run = True
        except Exception as exc:
            error = f"{type(exc).__name__}: {exc}"
    finally:
        if not ok_run:
            co.cleanup()
        co.seal_and_end(ok_run)
        co.j.close()
        co.close_pipes()
    files = sorted(p.relative_to(rundir).as_posix() for p in (rundir / "blocks").glob("block-*.json")) \
        if (rundir / "blocks").is_dir() else []
    return {"run": rundir.name, "run_id": co.run_id, "triple": triple["triple"], "cell": triple["cell"],
            "completed": ok_run, "error": error,
            "blocks": [{"control": pb["control"], "order": pb["order"], "mode": pb["plan_block"]["mode"]}
                       for pb in blocks],
            "block_files": {f: sha((rundir / f).read_bytes()) for f in files},
            "decisions": {pb["control"]: {k: (co.decisions.get(pb["block"]) or {}).get(k)
                                          for k in ("status", "decision_id", "package_sha256", "actions", "executed",
                                                    "ack_status")} for pb in blocks},
            "children": [{"role": role, "returncode": p.returncode} for role, p in co.children]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="coordinator_v38")
    ap.add_argument("evidence_dir")
    ap.add_argument("--plan", required=True)
    ap.add_argument("--run-kind", required=True, choices=("trial", "main", "test"))
    ap.add_argument("--triples", help="comma-separated numbers of triples of the plan (default: all, in plan order)")
    ap.add_argument("--estimator-root", help="stage 2: a checkout of main with pilot132.py and the closure of live96")
    ap.add_argument("--estimator-python", help="stage 2: the interpreter of the estimator")
    a = ap.parse_args(argv)
    out = Path(a.evidence_dir).resolve()
    if out.exists():
        print(f"REFUSED: evidence directory exists: {out.name}", file=sys.stderr)
        return 2
    plan_raw = Path(a.plan).read_bytes()
    plan = json.loads(plan_raw.decode("utf-8"))
    if plan.get("format") != PL.FORMAT or plan.get("stage") not in PL.STAGE_MODES:
        print("REFUSED: not a plan of plan_v38.py", file=sys.stderr)
        return 2
    if not PL.balance(plan)["balanced"] and a.run_kind != "test":
        print("REFUSED: the plan is not balanced", file=sys.stderr)
        return 2
    if PL.check_parameters(plan["parameters"]):
        print(f"REFUSED: plan parameters: {PL.check_parameters(plan['parameters'])}", file=sys.stderr)
        return 2
    bridge = (a.estimator_root is not None, a.estimator_python is not None)
    if bridge[0] != bridge[1]:
        print("REFUSED: --estimator-root and --estimator-python go together", file=sys.stderr)
        return 2
    if plan["stage"] == 1 and bridge[0]:
        print("REFUSED: the estimator belongs to stage 2", file=sys.stderr)
        return 2
    if plan["stage"] == 2 and a.run_kind != "test" and not bridge[0]:
        print("REFUSED: a plan of stage 2 needs the bridge to the estimator (--estimator-root, --estimator-python)",
              file=sys.stderr)
        return 2
    if bridge[0]:
        tree = ES.check_tree(Path(a.estimator_root), Path(a.estimator_root) / ES.PILOT132)
        if not tree["ok"]:
            print("REFUSED: the files of the estimator differ from the frozen files (estimator_v38.check_tree)",
                  file=sys.stderr)
            return 2
    numbers = [t["triple"] for t in plan["triples"]]
    if a.triples:
        chosen = [int(x) for x in a.triples.split(",")]
        if not set(chosen) <= set(numbers) or len(set(chosen)) != len(chosen):
            print("REFUSED: unknown or repeated triple", file=sys.stderr)
            return 2
        numbers = [n for n in numbers if n in chosen]
    # this process only: the format of the coordinator journal and the identifier rule of 3.6 for the block messages
    sc.FORMAT = FORMAT_V38
    ad36.install()
    module38()
    work = None
    estimator = None
    try:
        if bridge[0]:                     # one verified copy for every run, outside the evidence directory
            work = Path(tempfile.mkdtemp(prefix="coordinator_v38_estimator_"))
            manifest = ES.prepare_copy(Path(a.estimator_root), Path(a.estimator_root) / ES.PILOT132, work / "copy")
            env = ES.environment(a.estimator_python)
            estimator = {"copy": str(work / "copy"), "python": a.estimator_python,
                         "declared": {"program": ES.PILOT132, "program_sha256": ES.PILOT132_SHA256,
                                      "manifest_sha256": manifest["manifest_sha256"], "files": len(manifest["files"]),
                                      "python": str(env.get("python")), "environment": env}}
        out.mkdir(parents=False)
        (out / "plan.json").write_bytes(plan_raw)
        runs = []
        by_n = {t["triple"]: t for t in plan["triples"]}
        for n in numbers:
            res = run_triple(out / f"triple-{n:02d}", plan, plan_raw, by_n[n], a.run_kind, estimator)
            runs.append(res)
            print(json.dumps({k: res[k] for k in ("run", "triple", "cell", "completed", "error")},
                             ensure_ascii=False), flush=True)
    except ES.Refused as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 2
    finally:
        if work is not None:
            shutil.rmtree(work, ignore_errors=True)
    index = {"format": "coordinator-v38-runs", "evidence_kind": EVIDENCE, "plan_sha256": sha(plan_raw),
             "run_kind": a.run_kind, "stage": plan["stage"], "estimator": None if estimator is None
             else estimator["declared"], "runs": runs}
    with open(out / "runs.json", "x", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(index, ensure_ascii=False, indent=1, sort_keys=True) + "\n")
    return 0 if all(r["completed"] for r in runs) else 1


if __name__ == "__main__":
    raise SystemExit(main())
