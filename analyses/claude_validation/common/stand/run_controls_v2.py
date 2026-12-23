"""Coordinator of the version-2 controls C1-C7; recount with evaluate_v2.py.

    python -X utf8 -B run_controls_v2.py <new evidence dir> [--scenario FILE] [--only C1,C3]
    python -X utf8 -B run_controls_v2.py <new evidence dir> --remote
        (node addresses from --recipient/--meter/--service HOST:PORT or from the environment
         variables STAND_RECIPIENT_ADDR, STAND_METER_ADDR, STAND_SERVICE_ADDR)

Local mode (default) starts the three nodes (node_v2.py) as separate processes on 127.0.0.1 with
ephemeral ports; their journals are written directly into <dir>/journals.  Remote mode uses nodes
already started on other hosts and, at the end, receives their journals with the 'stop' message
(return_journals) and writes them into <dir>/journals.  Clients run on the coordinator's host in
both modes.  No address is written to any stored file.

The evidence directory must not exist; it receives scenario.json (byte copy of the input),
journals/*.jsonl, evaluation.json (evaluate_v2.py run as a separate process) and
expectations.json.  The coordinator journal (coordinator.jsonl) is the closed table: it declares,
before any measurement, every block (with its control name and order), every task (with its side,
opaque identifiers, the SHA-256 of each of its three parts) and the four planned background
requests of each side.  Neither the side nor the control name nor the order is sent to the
recipient or the meter (adapter_v2).
Exit 0 only if every expected result of the scenario is reproduced.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import signal
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import adapter_v2 as ad  # noqa: E402
import stand_common_v2 as sc  # noqa: E402

PY = [sys.executable, "-X", "utf8", "-B"]
SIDES = ("regular", "additional")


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


def _start_node(role, jdir, extra=()):
    env = {k: v for k, v in os.environ.items() if k not in ("STAND_BIND", "STAND_SERVICE_ADDR")}
    p = subprocess.Popen(PY + [str(HERE / "node_v2.py"), "--role", role, "--journal-dir", str(jdir), *extra],
                         stdout=subprocess.PIPE, stdin=subprocess.DEVNULL, text=True, encoding="utf-8",
                         cwd=str(HERE), env=env)
    port = _read_ready(p, role)
    return p, (sc.LOCAL_HOST, port)


def _opaque(prefix):
    return f"{prefix}{secrets.token_hex(5)}"


def payload_text(ids: dict, part: int, nonce: str) -> str:
    """Content of one part: canonical JSON naming its own task and part, plus a random nonce."""
    return json.dumps({**ids, "part": part, "nonce": nonce}, sort_keys=True, separators=(",", ":"))


def build_plan(scen: dict, run_id: str, only=None) -> list[dict]:
    """The closed table: opaque identifiers, part contents and planned requests of every block."""
    plan = []
    for order, b in enumerate(scen["blocks"], 1):
        if only and b["control"] not in only:
            continue
        block = _opaque("b-")
        tasks = {}
        for side in SIDES:
            ids = {"run_id": run_id, "block": block, "session": _opaque("s-"), "task": _opaque("t-"),
                   "operation": _opaque("o-")}
            payloads = {n: payload_text(ids, n, secrets.token_hex(8)) for n in (1, 2, 3)}
            planned = [{"request_id": _opaque("p-"), "slot": s} for s in scen["planned_slots"]]
            tasks[side] = {"ids": ids, "payloads": payloads, "planned": planned,
                           "digests": {n: hashlib.sha256(payloads[n].encode("utf-8")).hexdigest() for n in payloads}}
        plan.append({"control": b["control"], "order": order, "block": block, "spec": b, "tasks": tasks})
    return plan


def request_id_of(plan_block: dict, side: str, slot: int) -> str:
    t = plan_block["tasks"][side]
    for p in t["planned"]:
        if p["slot"] == slot:
            return p["request_id"]
    return f"{t['ids']['task']}:{slot:03d}"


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
        add(c, "background norm of block", exp["background_norm"], p["background_norm_block"])
        add(c, "pair outcome", exp["pair"], p["pair_outcome"])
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
        if exp.get("foreign_part_of") is not None:
            src = tasks[(c, exp["foreign_part_of"][0])]["key"]
            got = [(f["part"], f["content_of"]["task"], f["content_of"]["part"]) for f in add_t["foreign_parts"]]
            add(c, "foreign part detected (part, source task, source part)",
                [[exp["foreign_part_of"][1], src["task"], exp["foreign_part_of"][1]]], [list(g) for g in got])
    return checks


def request_id_of_from_ev(ev: dict, control: str, side: str, slot: int) -> str:
    t = next(t for t in ev["tasks"] if t["control"] == control and t["side"] == side)
    for p in t["planned_declared"]:
        if p["slot"] == slot:
            return p["request_id"]
    return f"{t['key']['task']}:{slot:03d}"


# ------------------------------------------------------------------ run

class Coordinator:
    def __init__(self, out: Path, scen: dict, raw: bytes, remote: bool, addrs: dict, only):
        self.out, self.scen, self.remote, self.only = out, scen, remote, only
        self.jdir = out / "journals"
        self.run_id = "ctl2-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)
        self.j = sc.Journal(self.jdir / "coordinator.jsonl", "coordinator")
        self.j.write("run_start", run_id=self.run_id, scenario_id=scen["scenario_id"],
                     scenario_sha256=hashlib.sha256(raw).hexdigest(), mode="remote" if remote else "local",
                     format=ad.FORMAT, only=sorted(only) if only else None)
        self.addrs = addrs
        self.procs, self.pids = [], {}

    def call(self, role, msg, timeout=5.0):
        return sc.call(self.addrs[role], msg, timeout=timeout)

    def hello(self, role):
        r = self.call(role, {"type": "hello"})
        if not r or r.get("role") != role:
            raise RuntimeError(f"{role} did not answer hello")
        self.pids.setdefault(role, []).append(r["pid"])
        self.j.write("role_hello", node_role=role, node_clock_id=r["clock_id"], python=r["python"],
                     perf_resolution_ns=r["clocks"]["perf_counter"]["resolution_ns"])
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
        p, sa = _start_node("service", self.jdir)
        self.procs.append(p)
        self.addrs["service"] = sa
        p, ma = _start_node("meter", self.jdir, ["--service", sc.format_addr(sa)])
        self.procs.append(p)
        self.addrs["meter"] = ma
        p, ra = _start_node("recipient", self.jdir)
        self.procs.append(p)
        self.addrs["recipient"] = ra

    def declare(self, plan):
        for pb in plan:
            self.j.write("declare_block", run_id=self.run_id, block=pb["block"], control=pb["control"],
                         order=pb["order"])
            for side in SIDES:
                t = pb["tasks"][side]
                self.j.write("declare", **t["ids"], side=side, operation_type=self.scen["operation_type"],
                             parts=[{"part": n, "sha256": t["digests"][n]} for n in (1, 2, 3)],
                             planned=t["planned"])

    def run_block(self, pb, recipient_clock):
        scen, spec, name = self.scen, pb["spec"], pb["block"]
        self.j.write("block_start", run_id=self.run_id, block=name)
        if spec.get("fresh_recipient"):
            self.j.write("restart_planned", run_id=self.run_id, block=name, previous_clock_id=recipient_clock,
                         graceful=True)
            self.call("recipient", {"type": "restart", "graceful": True, "successor_delay_ms": 0})
            recipient_clock = self.wait_successor(recipient_clock)
        for d in spec.get("service_delays", []):
            rid = request_id_of(pb, d["side"], d["slot"])
            self.call("service", {"type": "delay", "request_id": rid, "delay_ms": d["delay_ms"]})
            self.j.write("fault_injected", run_id=self.run_id, block=name, kind="service_delay", request_id=rid,
                         delay_ms=d["delay_ms"])
        for d in spec.get("meter_suppress", []):
            rid = request_id_of(pb, d["side"], d["slot"])
            self.call("meter", {"type": "suppress", "request_id": rid})
            self.j.write("fault_injected", run_id=self.run_id, block=name, kind="meter_suppress", request_id=rid)
        clients = []
        for side in SIDES:
            t = pb["tasks"][side]
            task_spec = next(x for x in spec["tasks"] if x["side"] == side)
            lease = f"lease-{secrets.token_hex(4)}"
            c_lease = lease if task_spec["initial_lease"] == "current" else f"lease-stale-{secrets.token_hex(4)}"
            p = subprocess.Popen(PY + [str(HERE / "client_v2.py"), "--journal",
                                       str(self.jdir / f"client-{t['ids']['task']}.jsonl")],
                                 stdout=subprocess.PIPE, stdin=subprocess.PIPE, text=True, encoding="utf-8",
                                 cwd=str(HERE))
            self.procs.append(p)
            p.stdin.write(json.dumps({"recipient": sc.format_addr(self.addrs["recipient"]), "ids": t["ids"],
                                      "lease": c_lease, "tick_ms": scen["tick_ms"],
                                      "items": client_items(scen, pb, side)}) + "\n")
            p.stdin.flush()
            _read_ready(p, "client")
            clients.append((p, t, lease))
        for p, t, lease in clients:
            r = self.call("recipient", ad.make_open(t["ids"], scen["operation_type"], lease))
            if not r or r.get("status") != 200:
                raise RuntimeError(f"open refused: {r}")
            self.j.write("open_acknowledged", **t["ids"], recipient_clock_id=r["clock_id"], ack_seq=r["ack_seq"])
        tasks = [{**pb["tasks"][s]["ids"], "operation_type": scen["operation_type"], "planned": pb["tasks"][s]["planned"]}
                 for s in SIDES]
        box = []
        bmsg = ad.make_block(self.run_id, name, tasks, scen["meter_period_ms"], scen["block_ms"])
        mth = threading.Thread(target=lambda: box.append(self.call("meter", bmsg, timeout=scen["block_ms"] / 1000 + 20)),
                               daemon=True)
        mth.start()
        for p, _, _ in clients:
            p.stdin.write("GO\n")
            p.stdin.flush()
        t_go = self.j.write("clients_go", run_id=self.run_id, block=name)["perf_ns"]
        rr = spec.get("recipient_restart")
        if rr:
            sc.sleep_until_perf(t_go + int(rr["after_go_ms"]) * 1_000_000)
            if rr["planned"]:
                self.j.write("restart_planned", run_id=self.run_id, block=name, previous_clock_id=recipient_clock,
                             graceful=False)
            self.call("recipient", {"type": "restart", "graceful": False,
                                    "successor_delay_ms": int(rr["successor_delay_ms"])})
            self.j.write("fault_injected", run_id=self.run_id, block=name, kind="recipient_restart",
                         previous_clock_id=recipient_clock, successor_delay_ms=int(rr["successor_delay_ms"]))
        for p, _, _ in clients:
            p.wait(timeout=60)
        mth.join(timeout=scen["block_ms"] / 1000 + 30)
        if not box or not box[0] or box[0].get("status") != "done":
            raise RuntimeError(f"meter block {pb['control']} did not finish: {box}")
        if rr:
            recipient_clock = self.wait_successor(recipient_clock)
        self.j.write("block_end", run_id=self.run_id, block=name)
        return recipient_clock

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
        """Error path only: stop the nodes of this run (journals stay where they were written) and
        end local processes started by this run (children and recipient successors)."""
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
    ap.add_argument("--scenario", default=str(HERE / "scenario_controls_v2.json"))
    ap.add_argument("--only", help="comma-separated control names, e.g. C3,C7")
    ap.add_argument("--remote", action="store_true")
    ap.add_argument("--recipient")
    ap.add_argument("--meter")
    ap.add_argument("--service")
    a = ap.parse_args(argv)
    out = Path(a.evidence_dir)
    if out.exists():
        print(f"REFUSED: evidence directory exists: {out.name}", file=sys.stderr)
        return 2
    addrs = {}
    if a.remote:
        addrs = {"recipient": sc.addr_from(a.recipient, "STAND_RECIPIENT_ADDR"),
                 "meter": sc.addr_from(a.meter, "STAND_METER_ADDR"),
                 "service": sc.addr_from(a.service, "STAND_SERVICE_ADDR")}
    raw = Path(a.scenario).read_bytes()
    scen = json.loads(raw.decode("utf-8"))
    only = set(a.only.split(",")) if a.only else None
    if only and not only <= {b["control"] for b in scen["blocks"]}:
        print("REFUSED: unknown control in --only", file=sys.stderr)
        return 2
    out.mkdir(parents=False)
    (out / "journals").mkdir()
    (out / "scenario.json").write_bytes(raw)
    co = Coordinator(out, scen, raw, a.remote, addrs, only)
    plan = build_plan(scen, co.run_id, only)
    ok_run = False
    try:
        co.declare(plan)                      # closed table and planned requests before any measurement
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
        co.j.write("run_end", run_id=co.run_id, completed=ok_run)
        co.j.close()

    r = subprocess.run(PY + [str(HERE / "evaluate_v2.py"), str(out), "--out", str(out / "evaluation.json")],
                       cwd=str(HERE))
    if r.returncode != 0:
        print("evaluate_v2.py failed", file=sys.stderr)
        return 1
    ev = json.loads((out / "evaluation.json").read_text(encoding="utf-8"))
    checks = check_expectations(ev, scen)
    ok = bool(checks) and all(c["ok"] for c in checks)
    with open(out / "expectations.json", "x", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps({"evidence_kind": ev["evidence_kind"], "all_reproduced": ok, "checks": checks},
                           ensure_ascii=False, indent=1) + "\n")
    for c in checks:
        print(("OK  " if c["ok"] else "FAIL") + f" {c['block']}: {c['check']}: expected {c['expected']} got {c['got']}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
