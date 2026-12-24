"""Coordinator of the version-3.1 controls; recount with evaluate_v3.py.

    python -X utf8 -B run_controls_v3.py <new evidence dir> --mode controls-3500 [--only C1,C3]
    python -X utf8 -B run_controls_v3.py <new evidence dir> --mode controls-3500 --scenario scenario_sends_v3.json
    python -X utf8 -B run_controls_v3.py <new evidence dir> --mode wire56-3300 --wire56-messages FILE
    ... --remote   (node addresses from --recipient/--meter/--service HOST:PORT or from the
                    environment variables STAND_RECIPIENT_ADDR, STAND_METER_ADDR, STAND_SERVICE_ADDR;
                    placement from --placement or STAND_PLACEMENT, required:
                    coordinator=LABEL,recipient=LABEL,meter=LABEL,service=LABEL)

Mode controls-3500 runs the controls C1-C7 (scenario_controls_v3.json, load window 3500 ms) or
the delayed-send controls S1-S2 (scenario_sends_v3.json); mode wire56-3300 runs one block W1
built from the three lines printed by Codex's wire56.py (scenario_wire56_v3.json, window
3300 ms, the settings of the joint series): the block line is sent to the meter byte for byte and
the two open lines to the recipient byte for byte.  One run serves one mode; the nodes must have
been started in the same mode.

Placement (version 3.1): a local run starts every process on this computer with the host label
'loopback'; a remote run declares the host label of every role at launch and refuses to measure
if a node's 'hello' reports another label.  run_start records the placement; the recount builds
the evidence kind from it and from the mode.

Before any measurement the coordinator journal (coordinator.jsonl, the closed table) records
declare_mode (window, deadline, period, planned slot map), every block (control name, order, the
side of each task of the block message, the order of the opens, SHA-256 of the block line) and
every task (side, identifiers, the SHA-256 of each of its three parts, its four planned
request_ids in planned order, SHA-256 of its open line).  The side assignment and the order of
the opens are drawn independently (random.SystemRandom).  Nothing of this reaches the recipient or
the meter except the wire messages.

Sequence of one block: clients READY -> 'block' to the meter -> readiness reply (meter_ready)
-> the two opens (open_sent, open_confirmed with the five coordinates, clock_id, open_mono_ns)
-> GO -> await_coverage per task (coverage_confirmed or coverage_unconfirmed) -> session_check to
the meter (is its window still open, after both confirmations?) -> await_block_end
(meter_session_end).  After the session check the coordinator sends the recipient a liveness probe
with a fresh probe_id (alive_sent, alive_reply; v3.2, Codex message 34): only a reply of the same
recipient clock with that probe_id, matching the recipient's own alive_probe record written after
its deadline_covered record, shows that this process served beyond the coverage of both deadlines
(used to localise a later break of that clock).
Version 3.3 (Codex message 38): when a client ends it reports the seq of its last record
(client_cut); after meter_session_end, and before block_end, the coordinator asks the recipient,
the meter and the service for the boundary of their journals in this block (cut_sent; each node
writes one 'cut' record on its own clock; cut_ack names its seq, cut_unconfirmed records a missing
or wrong reply); a planned graceful restart confirms the close record of the previous recipient
(restart_ack).  Only these confirmed boundaries bound the preliminary per-block recount.
The recount judges the overlap of load and task only from this causal order; no reading of one
host's clock is compared with another host's.
Version 3.4 (Codex message 52): role_hello carries the clock_source the node reports (kernel boot id
and clocksource or null with the reason).  Every cut_ack, client_cut and restart_ack carries the chain
digest of the named boundary record (from_bytes, to_bytes, previous_chain_sha256, chain_sha256); a
reply without it is recorded as unconfirmed.  block_end is the coordinator's own boundary.  After
block_end the coordinator fetches every confirmed segment ('segment' message to the node; a client's
own file), checks it against the digest recorded before block_end, stores it in
blocks/block-NNN/<journal>.segment, recounts the preliminary outcome of the block from the segments
gathered so far (evaluate_v3.prefix_outcomes) and writes blocks/block-NNN.json; the record block_file
names the file and its SHA-256.  A node's or a client's segment that cannot be fetched, checked or
stored is listed in the file with its segment_status, and a failed recount is recorded in the file;
any other failure (the coordinator's own segment, the directory, the file) gives block_file with
status failed and the exception name; the run goes on.  The coordinator's own segment is stored first; an earlier boundary of a journal that was
written but not stored (a lost reply, a failed fetch) is bridged: the bytes in between are fetched
and must chain to the previous_chain_sha256 confirmed now (<journal>.bridge.segment).  Before run_end
the coordinator writes one more boundary of its own ('seal'); run_end carries its digest, which is
also printed (SEAL line) for the operator's console log.  A meter that fails to answer
session_check or await_block_end is recorded (session_check_reply / meter_session_end with the
reply status) instead of ending the run.  Two test faults of the interruption control (scenario_interrupt_v3.json, local runs only): meter_crash (the
meter ends without a close record after_go_ms after GO and a successor meter starts at once,
--successor-of) and coordinator_stop (after_go_ms after GO the coordinator journal is closed without
any further record; the coordinator then only waits for the clients and the meter's window, stops
the nodes without records and recounts: a model of an interrupted coordinator).

Local mode (default) starts the three nodes (node_v3.py) as separate processes on 127.0.0.1 with
ephemeral ports.  Remote mode uses nodes already started elsewhere and receives their journals
with the 'stop' message.  Clients run on the coordinator's host.  No address is written to any
stored file.  The evidence directory must not exist; it receives scenario.json (byte copy),
wire56_messages.jsonl (wire56 mode, byte copy), journals/, evaluation.json (evaluate_v3.py run
as a separate process) and expectations.json.  Exit 0 only if every expected result is reproduced.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import secrets
import signal
import subprocess
import sys
import threading
import uuid
import time
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import adapter_v3 as ad  # noqa: E402
import evaluate_v3 as E  # noqa: E402
import stand_common_v3 as sc  # noqa: E402

PY = [sys.executable, "-X", "utf8", "-B"]
SIDES = ("regular", "additional")
SCENARIOS = {"controls-3500": "scenario_controls_v3.json", "wire56-3300": "scenario_wire56_v3.json"}
SENDS_SCENARIO = "scenario_sends_v3.json"   # delayed-send controls S1-S2, mode controls-3500
RNG = random.SystemRandom()
INTERRUPT_FAULTS = ("recipient_restart", "meter_crash", "coordinator_stop")
DIGEST_FIELDS = ("from_bytes", "to_bytes", "previous_chain_sha256", "chain_sha256")


class CoordinatorStopped(Exception):
    """Version 3.4 interruption control: the coordinator journal was closed inside a block."""

    def __init__(self, pb):
        super().__init__(pb["control"])
        self.pb = pb


def digest_of(reply) -> dict | None:
    """The four chain-digest fields of a node's or a client's reply (version 3.4), or None."""
    if type(reply) is not dict:
        return None
    d = {k: reply.get(k) for k in DIGEST_FIELDS}
    ok = (type(d["from_bytes"]) is int and d["from_bytes"] >= 0 and type(d["to_bytes"]) is int
          and d["to_bytes"] > d["from_bytes"]
          and all(type(d[k]) is str and E.HEX64.fullmatch(d[k]) for k in ("previous_chain_sha256", "chain_sha256")))
    return d if ok else None


def _read_ready(p, what, timeout=20):
    box = []
    th = threading.Thread(target=lambda: box.append(p.stdout.readline()), daemon=True)
    th.start()
    th.join(timeout=timeout)
    line = box[0].strip() if box else ""
    if not line.startswith("READY"):
        p.kill()
        raise RuntimeError(f"{what} did not start (got {line!r})")
    parts = line.split()
    return int(parts[1]) if len(parts) > 1 else None


def _start_node(role, jdir, mode, extra=()):
    env = {k: v for k, v in os.environ.items() if k not in ("STAND_BIND", "STAND_SERVICE_ADDR", "STAND_HOST_LABEL")}
    p = subprocess.Popen(PY + [str(HERE / "node_v3.py"), "--role", role, "--mode", mode, "--journal-dir", str(jdir),
                               "--host-label", sc.LOOPBACK_LABEL, *extra],
                         stdout=subprocess.PIPE, stdin=subprocess.DEVNULL, text=True, encoding="utf-8",
                         cwd=str(HERE), env=env)
    port = _read_ready(p, role)
    return p, (sc.LOCAL_HOST, port)


def uid() -> str:
    return secrets.token_hex(16)


def payload_text(ids: dict, part: int, nonce: str) -> str:
    """Content of one part: canonical JSON naming its own task and part, plus a random nonce."""
    return json.dumps({**ids, "part": part, "nonce": nonce}, sort_keys=True, separators=(",", ":"))


def read_wire56(path: Path, window_ms: int, operation_type: str):
    """The three lines of wire56.py: block, open, open.  Returns (raw bytes, block line, open lines)."""
    raw = Path(path).read_bytes()
    text = raw.decode("utf-8")
    if "\r" in text or not text.endswith("\n"):
        raise SystemExit("wire56 messages: UTF-8 lines ending with LF are required")
    lines = text[:-1].split("\n")
    if len(lines) != 3:
        raise SystemExit("wire56 messages: exactly three lines are required")
    msgs = [json.loads(x) for x in lines]
    why = ad.check_exchange(msgs[0], msgs[1:], window_ms, operation_type)
    if why:
        raise SystemExit(f"wire56 messages refused: {why}")
    return raw, lines[0], lines[1:]


def build_plan(scen: dict, run_id: str | None, only=None, wire=None) -> tuple[str, list[dict]]:
    """The closed table: identifiers, wire lines, part contents and planned requests of every block."""
    window_ms = sc.MODES[scen["mode"]]
    plan = []
    if wire is not None:
        block_line, open_lines = wire
        bmsg = json.loads(block_line)
        run_id = bmsg["run_id"]
    for order, b in enumerate(scen["blocks"], 1):
        if only and b["control"] not in only:
            continue
        tasks = {}
        if wire is None:
            block = uid()
            tasks_order = list(SIDES)
            RNG.shuffle(tasks_order)
            for side in SIDES:
                ids = {"run_id": run_id, "block": block, "session": uid(), "task": uid(), "operation": uid()}
                tasks[side] = {"ids": ids, "request_ids": [uid() for _ in range(ad.PLANNED_PER_TASK)], "lease": uid()}
            bmsg = ad.make_block(run_id, block, [{**tasks[s]["ids"], "operation_type": scen["operation_type"],
                                                  "request_ids": tasks[s]["request_ids"]} for s in tasks_order],
                                 window_ms)
            b_line = sc.dumps_line(bmsg)
            for side in SIDES:
                tasks[side]["open_line"] = sc.dumps_line(ad.make_open(tasks[side]["ids"], scen["operation_type"],
                                                                      tasks[side]["lease"]))
        else:
            b_line = block_line
            block = bmsg["block"]
            tasks_order = list(SIDES)
            RNG.shuffle(tasks_order)            # assignment of the wire56 tasks to the sides
            opens = [json.loads(x) for x in open_lines]
            for idx, side in enumerate(tasks_order):
                t = bmsg["tasks"][idx]
                ids = {"run_id": run_id, "block": block, **{k: t[k] for k in ("session", "task", "operation")}}
                n = next(i for i, m in enumerate(opens) if m["task"] == t["task"])
                tasks[side] = {"ids": ids, "request_ids": list(t["request_ids"]), "lease": opens[n]["lease"],
                               "open_line": open_lines[n]}
        open_order = list(SIDES)
        RNG.shuffle(open_order)                 # drawn independently of the assignment
        for side in SIDES:
            t = tasks[side]
            t["payloads"] = {n: payload_text(t["ids"], n, secrets.token_hex(8)) for n in (1, 2, 3)}
            t["digests"] = {n: sc.sha256_text(t["payloads"][n]) for n in (1, 2, 3)}
        plan.append({"control": b["control"], "order": order, "block": block, "spec": b, "tasks": tasks,
                     "tasks_order": tasks_order, "open_order": open_order, "block_line": b_line})
    return run_id, plan


def request_id_of(plan_block: dict, side: str, slot: int) -> str:
    t = plan_block["tasks"][side]
    if slot in sc.PLANNED_SLOTS:
        return t["request_ids"][sc.PLANNED_SLOTS.index(slot)]
    return ad.unplanned_key(t["ids"]["task"], slot)


def client_items(scen: dict, pb: dict, side: str) -> list[dict]:
    task = next(t for t in pb["spec"]["tasks"] if t["side"] == side)
    items = [{"tick": 0, "action": "probe", "part": n} for n in (1, 2, 3)]
    for it in task["schedule"]:
        if it["action"] == "renew":
            items.append({"tick": it["tick"], "action": "renew"})
        else:
            src = it.get("content_of", side)
            items.append({"tick": it["tick"], "action": "attempt", "part": it["part"],
                          "payload": pb["tasks"][src]["payloads"][it["part"]]})
    items += [{"tick": scen["probe_late_tick"], "action": "probe", "part": n} for n in (1, 2, 3)]
    return items


# ------------------------------------------------------------------ expectations

def check_expectations(ev: dict, scen: dict) -> list[dict]:
    checks = []

    def add(block, name, expected, got):
        checks.append({"block": block, "check": name, "expected": expected, "got": got, "ok": expected == got})

    add("run", "integrity accepted (no integrity failure)", True, ev["integrity"]["accepted"])
    add("run", "mode", scen["mode"], ev["mode"])
    pairs = {p["control"]: p for p in ev["pairs"]}
    tasks = {(t["control"], t["side"]): t for t in ev["tasks"]}
    for b in scen["blocks"]:
        c = b["control"]
        p = pairs.get(c)
        if p is None:
            continue
        exp = b["expected"]
        add(c, "regular outcome", exp["regular"], p["regular"])
        add(c, "additional outcome", exp["additional"], p["additional"])
        add(c, "planned norm of block", exp["planned_norm"], p["planned_norm_block"])
        add(c, "background norm of block (window)", exp["background_norm"], p["background_norm_block"])
        add(c, "overlap of load window and tasks", exp["overlap"], p["overlap"]["state"])
        add(c, "pair outcome", exp["pair"], p["pair_outcome"])
        add(c, "meter ready before both opens", True, p["overlap"]["ready_before_opens"])
        add(c, "sends outside the window kept apart", exp.get("outside_window_records", 2),
            len(p["outside_window_records"]))
        add_t, reg_t = tasks[(c, "additional")], tasks[(c, "regular")]
        for name in exp.get("additional_failed_include", []):
            add(c, f"additional: condition '{name}' failed", True, name in add_t["failed_conditions"])
        if exp.get("additional_all_conditions_hold"):
            add(c, "additional: every condition of a negative outcome holds", [], add_t["failed_conditions"])
        if exp.get("third_part_after_fourth_attempt"):
            info = add_t.get("third_part_after_fourth_attempt") or {}
            add(c, "third part after the fourth attempt", True, info.get("after"))
            add(c, "third part at or before the deadline", "in_time", (add_t.get("third_part") or {}).get("deadline_class"))
        if "additional_parts_matching" in exp:
            add(c, "additional: matching parts", exp["additional_parts_matching"], add_t["parts_matching"])
        for d in b.get("service_delays", []):
            if not d.get("exceeds_norm", True):
                continue
            want = request_id_of_from_ev(ev, c, d["side"], d["slot"])
            add(c, f"background violation = injected delay ({d['side']} slot {d['slot']})", [want],
                [v["request_id"] for v in p["background_violations"] if v["side"] == d["side"]])
            add(c, "background violation carries its task id", True,
                all(v["task"] == tasks[(c, v["side"])]["key"]["task"] for v in p["background_violations"]))
        if "planned_violations" in exp:
            want = [request_id_of_from_ev(ev, c, s, slot) for s, slot in exp["planned_violations"]]
            got = [v["request_id"] for v in p["planned_violations"]]
            add(c, "planned violations (request ids)", want, got)
            add(c, "planned violations carry their task id", True,
                all(v["task"] == tasks[(c, v["side"])]["key"]["task"] for v in p["planned_violations"]))
        if "planned_missing" in exp:
            want = [request_id_of_from_ev(ev, c, s, slot) for s, slot in exp["planned_missing"]]
            got = add_t["norm"]["planned"]["missing"] + reg_t["norm"]["planned"]["missing"]
            add(c, "missing planned requests (request ids)", want, got)
        if "planned_scheduled_in_window_sent_outside" in exp:
            want = [request_id_of_from_ev(ev, c, s, slot) for s, slot in exp["planned_scheduled_in_window_sent_outside"]]
            got = [v["request_id"] for v in p["outside_window_records"] if v["planned"] and v["scheduled_inside"]]
            add(c, "planned in window, sent outside window (request ids)", want, got)
            add(c, "these planned requests are missing from the window totals", True,
                all(r not in [x["request_id"] for s in SIDES for x in tasks[(c, s)]["norm"]["planned"]["recorded"]]
                    for r in want))
        for s, slot in exp.get("fast_answer_outside_window", []):
            rid = request_id_of_from_ev(ev, c, s, slot)
            rec = next((v for v in p["outside_window_records"] if v["request_id"] == rid), {})
            add(c, f"fast answer outside the window ({s} slot {slot}) is within the norm", "within", rec.get("class"))
        for s, slot in exp.get("answered_after_window_end", []):
            rid = request_id_of_from_ev(ev, c, s, slot)
            rec = next((x for x in tasks[(c, s)]["norm"]["planned"]["recorded"] if x["request_id"] == rid), {})
            add(c, f"sent inside the window, answered after its end ({s} slot {slot}): counted in the window",
                [True, True, "within"], [rec.get("sent_since_window_start_ns", -1) < ev["declared_mode"]["window_ns"],
                                         rec.get("answered_after_window_end_ns", -1) > 0, rec.get("class")])
            add(c, f"block_close written after that answer ({s} slot {slot})", True,
                rid in tasks[(c, s)]["norm"]["background"]["answered_after_window_end"])
        for d in b.get("meter_send_delays", []):
            rid = request_id_of_from_ev(ev, c, d["side"], d["slot"])
            rec = next((v for s in SIDES for v in tasks[(c, s)]["norm"]["planned"]["recorded"] + p["outside_window_records"]
                        if v["request_id"] == rid), {})
            add(c, f"injected send delay visible in the marks ({d['side']} slot {d['slot']}): "
                   "sent - scheduled >= delay", True, rec.get("sent_after_scheduled_ns", -1) >= d["delay_ms"] * 1_000_000)
        if exp.get("foreign_part_of") is not None:
            src = tasks[(c, exp["foreign_part_of"][0])]["key"]
            got = [(f["part"], f["content_of"]["task"], f["content_of"]["part"]) for f in add_t["foreign_parts"]]
            add(c, "foreign part detected (part, source task, source part)",
                [[exp["foreign_part_of"][1], src["task"], exp["foreign_part_of"][1]]], [list(g) for g in got])
        if ev.get("version") == "stand-v3.4":
            _expect_v34(add, ev, b, p, tasks)
    if ev.get("version") == "stand-v3.4" and (ev.get("placement") or {}).get("deployment") == "local-loopback":
        add("run", "kernel separation of the clocks not shown on one computer", "not_shown",
            ev["clock_sources"]["kernel_separation"]["status"])
    return checks


def _expect_v34(add, ev: dict, b: dict, p: dict, tasks: dict) -> None:
    """Version 3.4 expectations (only for evaluations of stand-v3.4 journals)."""
    c, exp = b["control"], b["expected"]
    files = {x["control"]: x for x in ev["block_files"]["blocks"]}
    f = files.get(c, {})
    add(c, "block file status", exp.get("block_file", "verified"), p["block_file_status"])
    if "prefix_status" in exp:
        add(c, "preliminary status of the block", exp["prefix_status"], p["prefix_status"])
    if f.get("status") in ("verified", "unanchored", "final_journal_differs", "unrecorded"):
        add(c, "preliminary status stored in the block file equals the recount", p["prefix_status"],
            f.get("prefix_status"))
    if f.get("status") in ("verified", "unanchored"):
        add(c, "block file agrees with the final prefix", True, f.get("agrees_with_final_prefix"))
    reg = next((x for x in ev["request_registration"]["blocks"] if x["control"] == c), None)
    if reg is not None:
        for side in SIDES:
            sd = reg["sides"][side]
            add(c, f"{side}: every request received ok was dispatched, accepted and answered",
                sd["received_ok"], sd["received_ok_dispatched_accepted_answered"])
        for d in b.get("meter_suppress", []):
            rid = request_id_of_from_ev(ev, c, d["side"], d["slot"])
            got = next(({"category": x["category"], "injected": x.get("injected")}
                        for x in reg["sides"][d["side"]]["requests"] if x["request_id"] == rid), None)
            add(c, f"suppressed request not dispatched ({d['side']} slot {d['slot']})",
                {"category": "not_dispatched", "injected": True}, got)
    if "planned_unknown_reason" in exp:
        for side in SIDES:
            add(c, f"{side}: planned norm unknown because of {exp['planned_unknown_reason']}", True,
                exp["planned_unknown_reason"] in tasks[(c, side)]["norm"]["planned"].get("unknown_reasons", []))


def request_id_of_from_ev(ev: dict, control: str, side: str, slot: int) -> str:
    t = next(t for t in ev["tasks"] if t["control"] == control and t["side"] == side)
    if slot in sc.PLANNED_SLOTS:
        return t["request_ids_declared"][sc.PLANNED_SLOTS.index(slot)]
    return ad.unplanned_key(t["key"]["task"], slot)


# ------------------------------------------------------------------ run

class Coordinator:
    def __init__(self, out: Path, scen: dict, raw: bytes, remote: bool, addrs: dict, only, run_id, wire_raw,
                 placement: dict):
        self.out, self.scen, self.remote, self.only = out, scen, remote, only
        self.placement = placement
        self.mode = scen["mode"]
        self.window_ms = sc.MODES[self.mode]
        self.jdir = out / "journals"
        self.run_id = run_id
        self.j = sc.Journal(self.jdir / "coordinator.jsonl", "coordinator", self.mode,
                            host_label=placement["hosts"]["coordinator"])
        self.j.write("run_start", run_id=self.run_id, scenario_id=scen["scenario_id"],
                     scenario_sha256=hashlib.sha256(raw).hexdigest(), deployment="remote" if remote else "local",
                     only=sorted(only) if only else None,
                     wire56_sha256=hashlib.sha256(wire_raw).hexdigest() if wire_raw is not None else None,
                     placement=placement)
        self.addrs = addrs
        self.procs, self.pids = [], {}
        self.blocks_dir = out / "blocks"
        self.assembled: dict[str, bytes] = {}    # journal name -> bytes of its confirmed segments so far
        self.chain_of: dict[str, str] = {}       # journal name -> chain of its last stored boundary
        self.current = None                      # (plan block, clients, coverage waiters) of the running block

    def call(self, role, msg, timeout=5.0):
        return sc.call(self.addrs[role], msg, timeout=timeout)

    def hello(self, role):
        r = self.call(role, {"type": "hello"})
        if not r or r.get("role") != role:
            raise RuntimeError(f"{role} did not answer hello")
        if r.get("mode") != self.mode or r.get("format") != sc.FORMAT:
            raise RuntimeError(f"{role} runs mode {r.get('mode')} / format {r.get('format')}, not {self.mode} / {sc.FORMAT}")
        if r.get("host_label") != self.placement["hosts"][role]:
            raise RuntimeError(f"{role} reports host label {r.get('host_label')!r}, placement declares "
                               f"{self.placement['hosts'][role]!r}")
        self.pids.setdefault(role, []).append(r["pid"])
        self.j.write("role_hello", node_role=role, node_clock_id=r["clock_id"], python=r["python"], node_mode=r["mode"],
                     perf_resolution_ns=r["clocks"]["perf_counter"]["resolution_ns"],
                     monotonic_resolution_ns=r["clocks"]["monotonic"]["resolution_ns"], host_label=r["host_label"],
                     clock_source=r.get("clock_source"))
        return r["clock_id"]

    def wait_successor(self, old_clock, timeout_s=30.0):
        end = time.perf_counter() + timeout_s
        while time.perf_counter() < end:
            try:
                r = self.call("recipient", {"type": "hello"}, timeout=1.0)
                if r and r.get("clock_id") != old_clock:
                    break
            except OSError:
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError("recipient successor did not start")
        return self.hello("recipient")

    def start_nodes(self):
        if self.remote:
            return
        p, sa = _start_node("service", self.jdir, self.mode)
        self.procs.append(p)
        self.addrs["service"] = sa
        p, ma = _start_node("meter", self.jdir, self.mode, ["--service", sc.format_addr(sa)])
        self.procs.append(p)
        self.addrs["meter"] = ma
        p, ra = _start_node("recipient", self.jdir, self.mode)
        self.procs.append(p)
        self.addrs["recipient"] = ra

    def declare(self, plan):
        self.j.write("declare_mode", window_ns=self.window_ms * 1_000_000, deadline_ns=sc.DEADLINE_MS * 1_000_000,
                     period_ns=sc.PERIOD_MS * 1_000_000, window_slots=ad.window_slots(self.window_ms, sc.PERIOD_MS),
                     planned_slots=list(sc.PLANNED_SLOTS), norm_ns=sc.NORM_MS * 1_000_000,
                     gap_ns=sc.GAP_MS * 1_000_000)
        for pb in plan:
            self.j.write("declare_block", run_id=self.run_id, block=pb["block"], control=pb["control"],
                         order=pb["order"], tasks_order=pb["tasks_order"], open_order=pb["open_order"],
                         block_message_sha256=sc.sha256_text(pb["block_line"]))
            for side in SIDES:
                t = pb["tasks"][side]
                self.j.write("declare", **t["ids"], side=side, operation_type=self.scen["operation_type"],
                             parts=[{"part": n, "sha256": t["digests"][n]} for n in (1, 2, 3)],
                             request_ids=t["request_ids"], open_message_sha256=sc.sha256_text(t["open_line"]))

    def await_coverage(self, ids):
        try:
            self._await_coverage(ids)
        except ValueError:          # v3.4 coordinator_stop: the journal was closed meanwhile; nothing more is recorded
            pass

    def _await_coverage(self, ids):
        timeout_ms = sc.DEADLINE_MS + 1500
        try:
            r = self.call("recipient", {"type": "await_coverage", **ids, "timeout_ms": timeout_ms},
                          timeout=timeout_ms / 1000 + 2)
        except OSError as exc:
            self.j.write("coverage_unconfirmed", **ids, reason=f"connection:{type(exc).__name__}")
            return
        if r and r.get("status") == "covered":
            self.j.write("coverage_confirmed", **{k: r.get(k) for k in ad.TASK_IDS}, recipient_clock_id=r.get("clock_id"),
                         covered_seq=r.get("covered_seq"), covering_seq=r.get("covering_seq"),
                         since_open_mono_ns=r.get("since_open_mono_ns"))
        else:
            self.j.write("coverage_unconfirmed", **ids, reason=f"reply:{(r or {}).get('status')}")

    def run_block(self, pb, recipient_clock):
        scen, spec, name, rid0 = self.scen, pb["spec"], pb["block"], self.run_id
        self.j.write("block_start", run_id=rid0, block=name)
        confirmed, unconfirmed = [], []          # v3.4: confirmations of this block (for its block file)
        if spec.get("fresh_recipient"):
            self.j.write("restart_planned", run_id=rid0, block=name, previous_clock_id=recipient_clock, graceful=True)
            r = self.call("recipient", {"type": "restart", "graceful": True, "successor_delay_ms": 0})
            d = digest_of(r)
            if r and r.get("clock_id") == recipient_clock and type(r.get("close_seq")) is int and d is not None:
                # v3.3: the boundary of the previous recipient journal (its close record), confirmed before block_end;
                # v3.4: with the chain digest of the segment that close record ends
                confirmed.append(("recipient", self.j.write("restart_ack", run_id=rid0, block=name,
                                                            previous_clock_id=recipient_clock,
                                                            close_seq=r["close_seq"], **d)))
            recipient_clock = self.wait_successor(recipient_clock)
        for d in spec.get("service_delays", []):
            rid = request_id_of(pb, d["side"], d["slot"])
            self.call("service", {"type": "delay", "request_id": rid, "delay_ms": d["delay_ms"]})
            self.j.write("fault_injected", run_id=rid0, block=name, kind="service_delay", request_id=rid,
                         delay_ms=d["delay_ms"])
        for d in spec.get("meter_send_delays", []):
            rid = request_id_of(pb, d["side"], d["slot"])
            r = self.call("meter", {"type": "delay_send", "request_id": rid, "delay_ms": d["delay_ms"]})
            if not r or r.get("status") != "ok":
                raise RuntimeError(f"meter refused the send delay: {r}")
            self.j.write("fault_injected", run_id=rid0, block=name, kind="meter_send_delay", request_id=rid,
                         delay_ms=d["delay_ms"])
        for d in spec.get("meter_suppress", []):
            rid = request_id_of(pb, d["side"], d["slot"])
            self.call("meter", {"type": "suppress", "request_id": rid})
            self.j.write("fault_injected", run_id=rid0, block=name, kind="meter_suppress", request_id=rid)
        clients = []
        for side in SIDES:
            t = pb["tasks"][side]
            task_spec = next(x for x in spec["tasks"] if x["side"] == side)
            c_lease = t["lease"] if task_spec["initial_lease"] == "current" else uid()
            p = subprocess.Popen(PY + [str(HERE / "client_v3.py"), "--mode", self.mode, "--journal",
                                       str(self.jdir / f"client-{t['ids']['task']}.jsonl"),
                                       "--host-label", self.placement["hosts"]["coordinator"]],
                                 stdout=subprocess.PIPE, stdin=subprocess.PIPE, text=True, encoding="utf-8",
                                 cwd=str(HERE))
            self.procs.append(p)
            p.stdin.write(json.dumps({"recipient": sc.format_addr(self.addrs["recipient"]), "ids": t["ids"],
                                      "lease": c_lease, "tick_ms": scen["tick_ms"],
                                      "items": client_items(scen, pb, side)}) + "\n")
            p.stdin.flush()
            _read_ready(p, "client")
            clients.append(p)
        # 1. register the block and wait for the meter's readiness
        self.j.write("block_sent", run_id=rid0, block=name, message_sha256=sc.sha256_text(pb["block_line"]))
        r = sc.call_line(self.addrs["meter"], pb["block_line"], timeout=10.0)
        if not r or r.get("status") != "ready" or r.get("run_id") != rid0 or r.get("block") != name:
            raise RuntimeError(f"meter not ready: {r}")
        self.j.write("meter_ready", reply_status=r["status"], run_id=r["run_id"], block=r["block"],
                     meter_clock_id=r.get("clock_id"), ready_ns=r.get("ready_ns"))
        meter_clock = r.get("clock_id")
        # 2. only then open the tasks, in the order drawn for this block
        for side in pb["open_order"]:
            t = pb["tasks"][side]
            self.j.write("open_sent", **t["ids"], message_sha256=sc.sha256_text(t["open_line"]))
            r = sc.call_line(self.addrs["recipient"], t["open_line"], timeout=5.0)
            if not r or r.get("status") != 200:
                raise RuntimeError(f"open refused: {r}")
            self.j.write("open_confirmed", reply_status=r["status"], **{k: r.get(k) for k in ad.TASK_IDS},
                         recipient_clock_id=r.get("clock_id"), open_mono_ns=r.get("open_mono_ns"))
        for p in clients:
            p.stdin.write("GO\n")
            p.stdin.flush()
        t_go = self.j.write("clients_go", run_id=rid0, block=name)["perf_ns"]
        waiters = [threading.Thread(target=self.await_coverage, args=(pb["tasks"][s]["ids"],), daemon=True)
                   for s in SIDES]
        for th in waiters:
            th.start()
        self.current = (pb, clients, waiters)
        mc, cs = spec.get("meter_crash"), spec.get("coordinator_stop")
        if mc:
            # v3.4 interruption control: the meter ends without a close record; a successor starts at once
            sc.sleep_until_perf(t_go + int(mc["after_go_ms"]) * 1_000_000)
            try:
                self.call("meter", {"type": "crash"})
            except OSError:
                pass
            self.j.write("fault_injected", run_id=rid0, block=name, kind="meter_crash", previous_clock_id=meter_clock)
            p, ma = _start_node("meter", self.jdir, self.mode, ["--service", sc.format_addr(self.addrs["service"]),
                                                                "--successor-of", meter_clock])
            self.procs.append(p)
            self.addrs["meter"] = ma
            self.hello("meter")
        if cs:
            # v3.4 interruption control: from here on the coordinator journal gets no record (not even run_end)
            sc.sleep_until_perf(t_go + int(cs["after_go_ms"]) * 1_000_000)
            self.j.abandon()
            raise CoordinatorStopped(pb)
        rr = spec.get("recipient_restart")
        if rr:
            sc.sleep_until_perf(t_go + int(rr["after_go_ms"]) * 1_000_000)
            if rr["planned"]:
                self.j.write("restart_planned", run_id=rid0, block=name, previous_clock_id=recipient_clock,
                             graceful=False)
            self.call("recipient", {"type": "restart", "graceful": False,
                                    "successor_delay_ms": int(rr["successor_delay_ms"])})
            self.j.write("fault_injected", run_id=rid0, block=name, kind="recipient_restart",
                         previous_clock_id=recipient_clock, successor_delay_ms=int(rr["successor_delay_ms"]))
        for th in waiters:
            th.join(timeout=sc.DEADLINE_MS / 1000 + 10)
        # 3. after both answers of the recipient: is the meter's window still open?
        self.j.write("session_check_sent", run_id=rid0, block=name)
        try:
            r = self.call("meter", {"type": "session_check", "run_id": rid0, "block": name})
            status = (r or {}).get("status")
        except OSError as exc:      # v3.4: a meter that does not answer is recorded, the run goes on
            r, status = None, f"connection:{type(exc).__name__}"
        self.j.write("session_check_reply", reply_status=status, run_id=rid0, block=name,
                     meter_clock_id=(r or {}).get("clock_id"), check_seq=(r or {}).get("check_seq"),
                     in_window=(r or {}).get("in_window"))
        # 4. causal liveness check (Codex message 34): after both coverage confirmations, a probe with a fresh
        # probe_id; only the same recipient clock answering with this probe_id shows that the process that
        # confirmed the coverage was alive after it. A hello or an old reply does not.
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
        for side, p in zip(SIDES, clients):
            p.wait(timeout=60)
            cut = self.client_cut(rid0, name, pb["tasks"][side]["ids"]["task"], p)
            (confirmed if cut["event"] == "client_cut" else unconfirmed).append(("client", cut))
        try:
            r = self.call("meter", {"type": "await_block_end", "run_id": rid0, "block": name,
                                    "timeout_ms": self.window_ms + 10_000}, timeout=self.window_ms / 1000 + 15)
            status = (r or {}).get("status")
        except OSError as exc:
            r, status = None, f"connection:{type(exc).__name__}"
        # v3.4: a meter that did not finish the block (e.g. its successor after a crash: 404) is recorded with its
        # reply status and the block goes on to its cut round
        self.j.write("meter_session_end", reply_status=status, run_id=rid0, block=name,
                     meter_clock_id=(r or {}).get("clock_id"),
                     close_seq=(r or {}).get("close_seq") if status == "done" else None)
        if rr:
            recipient_clock = self.wait_successor(recipient_clock)
        acks, missing = self.cut_round(rid0, name)
        confirmed += [(x["node_role"], x) for x in acks]
        unconfirmed += [(x["node_role"], x) for x in missing]
        end, b_coord = self.j.write_boundary("block_end", run_id=rid0, block=name)
        self.current = None
        self.write_block_file(pb, end, b_coord, confirmed, unconfirmed)
        return recipient_clock

    def client_cut(self, run_id, block, task, p):
        """v3.3 (Codex message 38): the client's own report of its last record, read after it ended."""
        try:
            tail = p.stdout.read() if p.stdout else ""
        except (OSError, ValueError):
            tail = ""
        done = [x for x in tail.splitlines() if x.startswith("DONE ")]
        try:
            rep = json.loads(done[-1][5:]) if done else None
        except ValueError:
            rep = None
        d = digest_of(rep)
        if (type(rep) is dict and type(rep.get("clock_id")) is str and type(rep.get("last_seq")) is int
                and rep["last_seq"] >= 1 and d is not None):
            return self.j.write("client_cut", run_id=run_id, block=block, task=task, client_clock_id=rep["clock_id"],
                                last_seq=rep["last_seq"], **d)
        reason = ("no DONE line" if not done else "malformed DONE line" if type(rep) is not dict
                  or type(rep.get("last_seq")) is not int else "DONE line without digest")
        return self.j.write("client_cut_unconfirmed", run_id=run_id, block=block, task=task, reason=reason)

    def cut_round(self, run_id, block):
        """v3.3 (Codex message 38): before block_end every node names the boundary of its journal for this
        block on its own clock: one 'cut' record, whose seq the coordinator records in cut_ack."""
        cut_id = uuid.uuid4().hex
        self.j.write("cut_sent", run_id=run_id, block=block, cut_id=cut_id)
        acks, missing = [], []
        for role in ("recipient", "meter", "service"):
            reason = None
            try:
                r = self.call(role, {"type": "cut", "run_id": run_id, "block": block, "cut_id": cut_id}, timeout=5.0)
            except OSError as exc:
                r, reason = None, f"connection:{type(exc).__name__}"
            d = digest_of(r)
            if (r and r.get("status") == "cut" and r.get("cut_id") == cut_id and type(r.get("cut_seq")) is int
                    and type(r.get("clock_id")) is str and d is not None):
                acks.append(self.j.write("cut_ack", run_id=run_id, block=block, cut_id=cut_id, node_role=role,
                                         node_clock_id=r["clock_id"], cut_seq=r["cut_seq"], **d))
            else:
                if reason is None and r and r.get("status") == "cut" and d is None:
                    reason = "reply without digest"
                missing.append(self.j.write("cut_unconfirmed", run_id=run_id, block=block, cut_id=cut_id,
                                            node_role=role, reason=reason or f"reply:{(r or {}).get('status')}"))
        return acks, missing

    # ------------------------------------------------------------ v3.4: the block file

    def fetch(self, role, name, clock, a, b) -> bytes:
        """The bytes [a, b) of one journal: the coordinator's and the clients' own files, a node's by 'segment'."""
        if role in ("coordinator", "client"):
            with open(self.jdir / name, "rb") as f:
                f.seek(a)
                data = f.read(b - a)
            if len(data) != b - a:
                raise OSError("journal shorter than the boundary")
            return data
        r = self.call(role, {"type": "segment", "clock_id": clock, "from_bytes": a, "to_bytes": b}, timeout=10.0)
        if not r or r.get("status") != "segment" or (r.get("clock_id"), r.get("from_bytes"), r.get("to_bytes")) != (
                clock, a, b) or type(r.get("text")) is not str:
            raise OSError(f"segment reply {(r or {}).get('status')}")
        return r["text"].encode("utf-8")

    @staticmethod
    def _write_new(path: Path, data: bytes) -> None:
        with open(path, "xb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())

    def store(self, bdir: Path, name: str, role: str, clock: str, d: dict) -> tuple[str, str | None, dict | None]:
        """Fetch, check and store one confirmed segment; returns (segment_status, stored path or None, bridge or
        None). If an earlier boundary of this journal was written but not stored (a lost reply, a failed fetch or
        block file), the bytes between the stored part and this segment are fetched as a bridge: they must chain
        from the last stored boundary to the previous_chain_sha256 confirmed now (split at their own boundary
        records). Every failure is a status, never an exception, and leaves the stored part unchanged."""
        have = self.assembled.get(name, b"")
        prev = self.chain_of.get(name, sc.ZERO_CHAIN)
        made = []
        try:
            a, z = d["from_bytes"], d["to_bytes"]
            gap = b""
            if a < len(have):
                return "not_contiguous", None, None
            if a > len(have):
                gap = self.fetch(role, name, clock, len(have), a)
                if E.chain_over(prev, gap, role) != d["previous_chain_sha256"]:
                    return "not_contiguous", None, None
            elif d["previous_chain_sha256"] != prev:
                return "not_contiguous", None, None
            data = self.fetch(role, name, clock, a, z)
        except Exception:                        # a lost or malformed reply, an unreadable file
            return "fetch_failed", None, None
        if sc.chain_step(d["previous_chain_sha256"], data) != d["chain_sha256"]:
            return "digest_mismatch", None, None
        bridge = None
        try:
            if gap:
                made.append(bdir / f"{name}.bridge.segment")
                self._write_new(made[-1], gap)
                bridge = {"from_bytes": len(have), "to_bytes": a, "previous_chain_sha256": prev,
                          "chain_sha256": d["previous_chain_sha256"],
                          "segment": f"blocks/{bdir.name}/{name}.bridge.segment"}
            made.append(bdir / f"{name}.segment")
            self._write_new(made[-1], data)
        except Exception:
            for p in made:
                try:
                    p.unlink()
                except OSError:
                    pass
            return "store_failed", None, None
        self.assembled[name] = have + gap + data
        self.chain_of[name] = d["chain_sha256"]
        return "stored", f"blocks/{bdir.name}/{name}.segment", bridge

    def write_block_file(self, pb, end: dict, b_coord: dict, confirmed: list, unconfirmed: list) -> None:
        """v3.4: after block_end, the block file: confirmed segments, their digests, keys, clock sources and the
        preliminary outcome recounted from the segments alone. Any failure is recorded; the run goes on. The
        coordinator's own segment is stored first; a failed block file leaves the stored parts as they were before
        it (the next block bridges the gap)."""
        rid0, name = self.run_id, pb["block"]
        rel = f"blocks/block-{pb['order']:03d}.json"
        before = (dict(self.assembled), dict(self.chain_of))
        try:
            self.blocks_dir.mkdir(exist_ok=True)
            bdir = self.blocks_dir / f"block-{pb['order']:03d}"
            bdir.mkdir()
            status, cseg, cbridge = self.store(bdir, "coordinator.jsonl", "coordinator", self.j.clock_id, b_coord)
            if status != "stored":
                raise RuntimeError(f"coordinator segment {status}")
            sources = []
            for role, r in confirmed:
                d = {k: r[k] for k in DIGEST_FIELDS}
                if r["event"] == "cut_ack":
                    clock, seq, jname = r["node_clock_id"], r["cut_seq"], f"{r['node_clock_id']}.jsonl"
                elif r["event"] == "restart_ack":
                    clock, seq, jname = r["previous_clock_id"], r["close_seq"], f"{r['previous_clock_id']}.jsonl"
                else:
                    clock, seq, jname = r["client_clock_id"], r["last_seq"], f"client-{r['task']}.jsonl"
                status, seg, bridge = self.store(bdir, jname, role, clock, d)
                sources.append({"role": role, "clock_id": clock, "journal": jname, "confirmed_by": r["event"],
                                "confirmation_event_id": f"{r['clock_id']}:{r['seq']}", "boundary_seq": seq, **d,
                                "segment": seg, "segment_status": status, "bridge": bridge})
            sources.sort(key=lambda x: (x["role"], x["clock_id"]))
            journals = {n: E.parse_journal_bytes(data) for n, data in sorted(self.assembled.items())}
            try:
                row = next(x for x in E.prefix_outcomes(journals)["blocks"] if x["block"] == name)
            except Exception as exc:             # the recount of the segments failed: recorded in the file
                row = {"status": "recount_failed", "error": type(exc).__name__}
            spec_tasks = []
            for side in SIDES:
                t = pb["tasks"][side]
                spec_tasks.append({"side": side, **{k: t["ids"][k] for k in ("session", "task", "operation")},
                                   "request_ids": list(t["request_ids"])})
            cut_id = next((r["cut_id"] for _, r in confirmed + unconfirmed
                           if r["event"] in ("cut_ack", "cut_unconfirmed")), None)
            doc = {"format": "stand-v3.4-block", "label": "предварительно",
                   "evidence_kind": E.evidence_kind(self.mode, self.placement), "run_id": rid0, "block": name,
                   "control": pb["control"], "order": pb["order"],
                   "coordinator": {"clock_id": self.j.clock_id, "journal": "coordinator.jsonl",
                                   "block_end_seq": end["seq"], **b_coord, "segment": cseg, "bridge": cbridge},
                   "sources": sources,
                   "unconfirmed": [{"source": r["node_role"] if r["event"] == "cut_unconfirmed" else
                                    f"client of task {r['task']}", "event_id": f"{r['clock_id']}:{r['seq']}",
                                    "reason": r["reason"]} for _, r in unconfirmed],
                   "keys": {"cut_id": cut_id, "tasks": spec_tasks},
                   "clock_sources": E.clock_sources(journals, self.placement),
                   "prefix": row,
                   "recount": {"program": "evaluate_v3.py", "version": E.VERSION,
                               "program_sha256": hashlib.sha256((HERE / "evaluate_v3.py").read_bytes()).hexdigest()}}
            data = (json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=1) + "\n").encode("utf-8")
            with open(self.out / rel, "xb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            self.j.write("block_file", run_id=rid0, block=name, file=rel,
                         file_sha256=hashlib.sha256(data).hexdigest(), status="written",
                         coordinator_from_bytes=b_coord["from_bytes"], coordinator_to_bytes=b_coord["to_bytes"],
                         coordinator_chain_sha256=b_coord["chain_sha256"])
        except Exception as exc:                 # recorded, never ends the run
            self.assembled, self.chain_of = before
            self.j.write("block_file", run_id=rid0, block=name, file=rel, file_sha256=None, status="failed",
                         coordinator_from_bytes=b_coord["from_bytes"], coordinator_to_bytes=b_coord["to_bytes"],
                         coordinator_chain_sha256=b_coord["chain_sha256"], reason=type(exc).__name__)

    def seal_and_end(self, completed: bool) -> None:
        """v3.4: the record that closes the run is preceded by one more coordinator boundary ('seal'), so the
        block_file record of the last block lies inside a chained segment; run_end carries the digest of the seal.
        The digest is also printed for the operator's console log: only a copy kept outside the archive can show a
        consistent rewrite of the whole archive (the chain itself shows only inconsistent partial edits)."""
        _, b = self.j.write_boundary("seal", run_id=self.run_id)
        self.j.write("run_end", run_id=self.run_id, completed=completed, seal_from_bytes=b["from_bytes"],
                     seal_to_bytes=b["to_bytes"], seal_chain_sha256=b["chain_sha256"])
        print(f"SEAL coordinator.jsonl to_bytes {b['to_bytes']} chain_sha256 {b['chain_sha256']}", flush=True)

    def finish_after_stop(self, pb) -> None:
        """v3.4 coordinator_stop: no record any more; wait for the clients and the meter's window, stop the nodes."""
        _, clients, waiters = self.current
        for p in clients:
            try:
                p.wait(timeout=60)
            except subprocess.TimeoutExpired:
                p.kill()
        for th in waiters:
            th.join(timeout=sc.DEADLINE_MS / 1000 + 10)
        try:
            self.call("meter", {"type": "await_block_end", "run_id": self.run_id, "block": pb["block"],
                                "timeout_ms": self.window_ms + 10_000}, timeout=self.window_ms / 1000 + 15)
        except OSError:
            pass
        self.stop_nodes()

    def stop_nodes(self):
        for role in ("meter", "service", "recipient"):
            if self.remote:
                r = self.call(role, {"type": "stop", "return_journals": True}, timeout=30)
                if not r or "journals" not in r:
                    raise RuntimeError(f"{role}: no journals returned")
                for item in r["journals"]:
                    nm = Path(item["name"]).name
                    if not nm.startswith(role + "-") or not nm.endswith(".jsonl"):
                        raise RuntimeError(f"unexpected journal name from {role}")
                    with open(self.jdir / nm, "x", encoding="utf-8", newline="\n") as f:
                        f.write(item["text"])
                self.j.write("journals_received", node_role=role, files=sorted(Path(i["name"]).name for i in r["journals"]))
            else:
                self.call(role, {"type": "stop"})
        for p in self.procs:
            if p.poll() is None:
                try:
                    p.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    pass

    def cleanup(self):
        """Error path only: stop the nodes and the local processes started by this run."""
        for p in self.procs:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=10)
        for role in ("recipient", "meter", "service"):
            try:
                self.call(role, {"type": "stop"}, timeout=2.0)
            except (OSError, KeyError):
                pass
        if not self.remote:
            for pid in self.pids.get("recipient", [])[1:]:
                try:
                    os.kill(pid, signal.SIGTERM)
                except OSError:
                    pass


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("evidence_dir")
    ap.add_argument("--mode", required=True, choices=sorted(sc.MODES))
    ap.add_argument("--scenario")
    ap.add_argument("--wire56-messages", help="file with the three lines printed by wire56.py (mode wire56-3300)")
    ap.add_argument("--only", help="comma-separated control names, e.g. C3,C7")
    ap.add_argument("--remote", action="store_true")
    ap.add_argument("--recipient")
    ap.add_argument("--meter")
    ap.add_argument("--service")
    ap.add_argument("--placement", help="remote mode: coordinator=LABEL,recipient=LABEL,meter=LABEL,service=LABEL "
                                        "(or STAND_PLACEMENT); host labels, never addresses")
    a = ap.parse_args(argv)
    out = Path(a.evidence_dir).resolve()   # the nodes run in this directory; a relative path would point elsewhere
    if out.exists():
        print(f"REFUSED: evidence directory exists: {out.name}", file=sys.stderr)
        return 2
    raw = Path(a.scenario or HERE / SCENARIOS[a.mode]).read_bytes()
    scen = json.loads(raw.decode("utf-8"))
    if scen.get("mode") != a.mode:
        print("REFUSED: the scenario belongs to another mode", file=sys.stderr)
        return 2
    wire = wire_raw = None
    if a.mode == "wire56-3300":
        if not a.wire56_messages:
            print("REFUSED: mode wire56-3300 needs --wire56-messages", file=sys.stderr)
            return 2
        wire_raw, b_line, o_lines = read_wire56(Path(a.wire56_messages), sc.MODES[a.mode], scen["operation_type"])
        wire = (b_line, o_lines)
        if len(scen["blocks"]) != 1:
            print("REFUSED: one wire56 exchange serves exactly one block", file=sys.stderr)
            return 2
    elif a.wire56_messages:
        print("REFUSED: --wire56-messages belongs to mode wire56-3300", file=sys.stderr)
        return 2
    # v3.4 interruption control (scenario_interrupt_v3.json): local runs only, the stop in the last block, one fault
    only_ = set(a.only.split(",")) if a.only else None
    chosen = [b for b in scen["blocks"] if not only_ or b["control"] in only_]
    if any(b.get(k) for b in chosen for k in ("meter_crash", "coordinator_stop")):
        if a.remote:
            print("REFUSED: meter_crash and coordinator_stop are controls of a local run (the successor meter "
                  "starts on this computer)", file=sys.stderr)
            return 2
        if any(b.get("coordinator_stop") for b in chosen[:-1]):
            print("REFUSED: coordinator_stop belongs to the last block of the plan", file=sys.stderr)
            return 2
        if any(sum(bool(b.get(k)) for k in INTERRUPT_FAULTS) > 1 for b in chosen):
            print("REFUSED: one block carries at most one of " + ", ".join(INTERRUPT_FAULTS), file=sys.stderr)
            return 2
    addrs = {}
    if a.remote:
        try:
            hosts = sc.parse_placement(a.placement or os.environ.get("STAND_PLACEMENT"))
        except SystemExit as exc:
            print(f"REFUSED: {exc}", file=sys.stderr)
            return 2
        placement = {"deployment": "remote", "hosts": hosts}
        addrs = {"recipient": sc.addr_from(a.recipient, "STAND_RECIPIENT_ADDR"),
                 "meter": sc.addr_from(a.meter, "STAND_METER_ADDR"),
                 "service": sc.addr_from(a.service, "STAND_SERVICE_ADDR")}
    else:
        if a.placement:
            print("REFUSED: --placement belongs to --remote (a local run is placed on loopback)", file=sys.stderr)
            return 2
        placement = {"deployment": "local-loopback", "hosts": {r: sc.LOOPBACK_LABEL for r in sc.PLACEMENT_ROLES}}
    only = set(a.only.split(",")) if a.only else None
    if only and not only <= {b["control"] for b in scen["blocks"]}:
        print("REFUSED: unknown control in --only", file=sys.stderr)
        return 2
    out.mkdir(parents=False)
    (out / "journals").mkdir()
    (out / "scenario.json").write_bytes(raw)
    if wire_raw is not None:
        (out / "wire56_messages.jsonl").write_bytes(wire_raw)
    run_id, plan = build_plan(scen, uid(), only, wire)
    co = Coordinator(out, scen, raw, a.remote, addrs, only, run_id, wire_raw, placement)
    ok_run = stopped = False
    try:
        try:
            co.declare(plan)                      # closed table and the window of the mode before any measurement
            co.start_nodes()
            for role in ("service", "meter"):
                co.hello(role)
            clock = co.hello("recipient")
            for pb in plan:
                clock = co.run_block(pb, clock)
            co.stop_nodes()
            ok_run = True
        except CoordinatorStopped as exc:     # v3.4: the journal is closed; the processes still end cleanly
            stopped = True
            co.finish_after_stop(exc.pb)
            ok_run = True
    finally:
        if not ok_run:
            co.cleanup()
        if not stopped:
            co.seal_and_end(ok_run)
        co.j.close()

    r = subprocess.run(PY + [str(HERE / "evaluate_v3.py"), str(out), "--out", str(out / "evaluation.json")],
                       cwd=str(HERE))
    if r.returncode not in (0, 3):
        print("evaluate_v3.py refused the journals", file=sys.stderr)
        return 1
    ev = json.loads((out / "evaluation.json").read_text(encoding="utf-8"))
    checks = check_expectations(ev, scen)
    ok = bool(checks) and all(c["ok"] for c in checks)
    with open(out / "expectations.json", "x", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps({"evidence_kind": ev["evidence_kind"], "mode": scen["mode"], "all_reproduced": ok,
                            "checks": checks}, ensure_ascii=False, indent=1) + "\n")
    for c in checks:
        print(("OK  " if c["ok"] else "FAIL") + f" {c['block']}: {c['check']}: expected {c['expected']} got {c['got']}")
    print(f"{sum(c['ok'] for c in checks)}/{len(checks)} expectation checks reproduced")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
