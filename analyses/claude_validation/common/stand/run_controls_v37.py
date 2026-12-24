"""Coordinator of the version-3.7 controls (Codex message 70, item 2); recount with evaluate_v36.py and evaluate_v37.py.

    python -X utf8 -B run_controls_v37.py <new evidence dir> --set binding [--only R8,G8]
    python -X utf8 -B run_controls_v37.py <new evidence dir> --set undetermined [--only R10,U10]

Local run only (127.0.0.1, placement local-loopback, mode controls-3500), the processes of version 3.6 (the
version-3.4 recipient, meter, delivery service and clients started through as_v36.py; journals stand-v3.6, the wire
unchanged).  Coordinator37 inherits Coordinator36 (run_start names the expectations file and its SHA-256, copied
into the evidence directory before the first record; declare_block carries session_layout and reference_control).

Every block runs with staggered opens (open_stagger_ms, as Coordinator36.run_block_staggered: each client gets its
GO right after its own open, the second open_sent no earlier than open_stagger_ms after the first).  Changed here:

* fresh_recipient (scenario): right after block_start the planned graceful restart of version 3.4 (restart_planned,
  restart_ack with the boundary of the previous recipient journal, the successor's role_hello), so every block has a
  recipient process of its own.  Reason (DESIGN_v37.md, sec. 9, item 1): the unchanged base of 3.4 taints the
  recipient journal when a coverage confirmation differs from the recipient's record, and every task counted later on
  that recipient clock becomes 'unknown';
* declared fault coverage_reference_neighbour (scenario: the owner's side): the recipient is asked await_coverage for
  every task as usual; the neighbour's reply is recorded as usual; the owner's thread waits until the neighbour's
  record is written (at most NEIGHBOUR_WAIT_MS) and writes coverage_confirmed with the owner's five keys from the
  owner's own reply and the reference fields (recipient_clock_id, covered_seq, covering_seq, since_open_mono_ns) of the
  neighbour's reply; without a covered neighbour reply: coverage_unconfirmed, reason fault:neighbour_reply_unavailable;
* declared fault coverage_owner_undetermined (scenario: the owner's side): the owner's coverage_confirmed carries the
  run_id, block, session and task of the owner, the operation of the neighbour and the owner's own reference fields;
* fault_injected (kind, task = the owner) before block_start, as in 3.5 and 3.6.

After the run: evaluate_v36.py (evaluation.json; on a refusal its message is kept in refusal_v36.txt) and
evaluate_v37.py (admission.json); the expectations declared before the run are checked (expectations.json).
Exit 0 only if every expectation is reproduced.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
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
import run_controls_v36 as RC36  # noqa: E402
import stand_common_v3 as sc  # noqa: E402
import evaluate_v36 as V  # noqa: E402
import evaluate_v37 as L  # noqa: E402

BASE_PY = [sys.executable, "-X", "utf8", "-B"]
SETS = {"binding": ("scenario_v37_binding.json", "expected_v37_binding.json"),
        "undetermined": ("scenario_v37_undetermined.json", "expected_v37_undetermined.json")}
SIDES = RC.SIDES
LABEL = V.LABEL
FAULTS = L.FAULT_KINDS
NEIGHBOUR_WAIT_MS = sc.DEADLINE_MS + 3000
UNSUPPORTED = ("service_delays", "meter_send_delays", "meter_suppress", "meter_crash", "coordinator_stop",
               "recipient_restart", "coverage_record_dropped")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check_scenario(scen: dict) -> None:
    """Refused before the first record: a block without staggered opens, a fault of 3.1-3.6, two faults of 3.7 in one
    block or an owner side that is not a side."""
    for b in scen["blocks"]:
        bad = [k for k in UNSUPPORTED if b.get(k)]
        if bad:
            raise SystemExit(f"block {b['control']}: not supported in version 3.7: {bad}")
        if b.get("open_stagger_ms") is None:
            raise SystemExit(f"block {b['control']}: version 3.7 runs staggered blocks only (open_stagger_ms)")
        f = [k for k in FAULTS if b.get(k)]
        if len(f) > 1:
            raise SystemExit(f"block {b['control']}: more than one fault of 3.7")
        if f and b[f[0]] not in SIDES:
            raise SystemExit(f"block {b['control']}: {f[0]} names no side")
        if f and b["session_layout"] != "shared" and f[0] == "coverage_owner_undetermined":
            raise SystemExit(f"block {b['control']}: coverage_owner_undetermined needs a shared session")


class Coordinator37(RC36.Coordinator36):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.f37 = None

    def run_block(self, pb, recipient_clock):
        spec = pb["spec"]
        self.drop_cov = set()
        self.f37 = None
        kind = next((k for k in FAULTS if spec.get(k)), None)
        if kind is not None:
            owner_side = spec[kind]
            other = "additional" if owner_side == "regular" else "regular"
            owner, nb = pb["tasks"][owner_side]["ids"], pb["tasks"][other]["ids"]
            self.f37 = {"kind": kind, "owner": owner["task"], "neighbour": nb["task"],
                        "neighbour_operation": nb["operation"], "replies": {},
                        "written": {owner["task"]: threading.Event(), nb["task"]: threading.Event()}}
            self.j.write("fault_injected", run_id=self.run_id, block=pb["block"], kind=kind, task=owner["task"])
        return self.run_block_staggered(pb, recipient_clock)

    def run_block_staggered(self, pb, recipient_clock):
        """Coordinator36.run_block_staggered with the planned graceful restart of the recipient (version 3.4,
        fresh_recipient) right after block_start; every other step and record as there."""
        scen, spec, name, rid0 = self.scen, pb["spec"], pb["block"], self.run_id
        bad = [k for k in UNSUPPORTED if spec.get(k)]
        if bad:
            raise SystemExit(f"block {pb['control']}: not supported in version 3.7: {bad}")
        stagger_ns = int(spec["open_stagger_ms"]) * 1_000_000
        self.j.write("block_start", run_id=rid0, block=name)
        confirmed, unconfirmed = [], []
        if spec.get("fresh_recipient"):
            self.j.write("restart_planned", run_id=rid0, block=name, previous_clock_id=recipient_clock, graceful=True)
            r = self.call("recipient", {"type": "restart", "graceful": True, "successor_delay_ms": 0})
            d = RC.digest_of(r)
            if r and r.get("clock_id") == recipient_clock and type(r.get("close_seq")) is int and d is not None:
                confirmed.append(("recipient", self.j.write("restart_ack", run_id=rid0, block=name,
                                                            previous_clock_id=recipient_clock,
                                                            close_seq=r["close_seq"], **d)))
            recipient_clock = self.wait_successor(recipient_clock)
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
            th.join(timeout=(sc.DEADLINE_MS + NEIGHBOUR_WAIT_MS) / 1000 + 10)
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
        self.f37 = None
        self.write_block_file(pb, end, b_coord, confirmed, unconfirmed)
        return recipient_clock

    def _await_coverage(self, ids):
        f = self.f37
        if f is None or ids["task"] not in f["written"]:
            return super()._await_coverage(ids)
        task = ids["task"]
        timeout_ms = sc.DEADLINE_MS + 1500
        try:
            try:
                r = self.call("recipient", {"type": "await_coverage", **ids, "timeout_ms": timeout_ms},
                              timeout=timeout_ms / 1000 + 2)
                reason = f"reply:{(r or {}).get('status')}"
            except OSError as exc:
                r, reason = None, f"connection:{type(exc).__name__}"
            covered = bool(r) and r.get("status") == "covered"
            if not covered:
                if task != f["owner"]:
                    f["replies"][task] = None
                self.j.write("coverage_unconfirmed", **ids, reason=reason)
                return
            keys = {k: r.get(k) for k in ad.TASK_IDS}
            ref = {"recipient_clock_id": r.get("clock_id"), "covered_seq": r.get("covered_seq"),
                   "covering_seq": r.get("covering_seq"), "since_open_mono_ns": r.get("since_open_mono_ns")}
            if task != f["owner"]:
                f["replies"][task] = ref
                self.j.write("coverage_confirmed", **keys, **ref)
            elif f["kind"] == "coverage_owner_undetermined":
                # test fault: the owner's task, the neighbour's operation, the owner's own reference
                self.j.write("coverage_confirmed", **{**keys, "operation": f["neighbour_operation"]}, **ref)
            else:
                # test fault: the owner's keys, the reference of the neighbour's reply, after the neighbour's record
                f["written"][f["neighbour"]].wait(timeout=NEIGHBOUR_WAIT_MS / 1000)
                nref = f["replies"].get(f["neighbour"])
                if nref is None:
                    self.j.write("coverage_unconfirmed", **ids, reason="fault:neighbour_reply_unavailable")
                else:
                    self.j.write("coverage_confirmed", **keys, **nref)
        finally:
            f["written"][task].set()


# ------------------------------------------------------------------ expectations

def _filter_only(exp: dict, only) -> dict:
    """--only: the blocks named, the run-level checks that do not need the other blocks."""
    if not only:
        return exp
    e = json.loads(json.dumps(exp))
    if e.get("v36"):
        e["v36"]["blocks"] = {k: v for k, v in e["v36"]["blocks"].items() if k in only}
        e["v36"]["run"] = {k: (sorted(x for x in v if x[0] in only) if k == "v36_failures" else v)
                           for k, v in e["v36"]["run"].items() if k != "identifiers"}
        e["v36"]["secondary"] = None
    e["v37"]["blocks"] = {k: v for k, v in e["v37"]["blocks"].items() if k in only}
    run = e["v37"]["run"]
    keep = {"refused", "evaluate_v36_exit", "evaluate_v37_exit", "refusal_pattern", "refusal_names_faulty_record",
            "recipient_records_with_foreign_keys"}
    e["v37"]["run"] = {k: v for k, v in run.items() if k in keep}
    e["v37"]["base_failures"] = sorted(x for x in e["v37"].get("base_failures", []) if x[0] in only)
    return e


def check_expectations(ev, adm: dict, exp: dict, codes: dict, refusal_text) -> list[dict]:
    checks = []

    def add(block, name, expected, got):
        checks.append({"block": block, "check": name, "expected": expected, "got": got, "ok": expected == got})

    run = exp["v37"]["run"]
    add("run", "exit code of evaluate_v36.py", run["evaluate_v36_exit"], codes["evaluate_v36"])
    add("run", "exit code of evaluate_v37.py", run["evaluate_v37_exit"], codes["evaluate_v37"])
    add("run", "recount refused (layer of 3.7)", run["refused"], adm["summary"]["refused"])
    if ev is not None and exp.get("v36"):
        checks += RC36.check_expectations(ev, exp["v36"])
        got = sorted([x["control"], x["kind"]] for x in adm["evaluate_v36"]["base_failures"])
        add("run", "failures of the base (control, kind)", exp["v37"]["base_failures"], got)
        if "comparison_v36" in run:
            add("run", "comparison of 3.6: summary", run["comparison_v36"], ev["v36"]["comparison"]["summary"])
    if run.get("refusal_pattern"):
        add("run", "refusal text matches the declared pattern", True,
            bool(refusal_text and re.fullmatch(run["refusal_pattern"], refusal_text)))
        add("run", "refusal kept by the layer of 3.7", refusal_text,
            (adm["evaluate_v36"].get("refusal") or {}).get("text"))
    s = adm["summary"]
    for name, field in (("coverage_confirmed", "coverage_confirmed"), ("credited", "credited"),
                        ("transfers", "transfers"), ("erroneous_admissions_v37", "erroneous_admissions_v37"),
                        ("retractions_v37", "retractions_v37"), ("rule_1_agreement", "rule_1_agreement")):
        if name in run:
            add("run", f"layer of 3.7: {name}", run[name], s[field])
    if "classification" in run:
        add("run", "layer of 3.7: classification of coverage_confirmed", run["classification"],
            {k: v for k, v in s["classification"].items() if v})
    if "comparison_v37" in run:
        cs = adm["comparison"]["summary"] if adm.get("comparison") else None
        for k, v in run["comparison_v37"].items():
            add("run", f"comparison of 3.7: {k}", v, None if cs is None else cs.get(k))
    rk = adm["recipient_keys"]
    if "recipient_records_with_foreign_keys" in run:
        add("run", "recipient records with foreign keys", run["recipient_records_with_foreign_keys"],
            rk["records_with_foreign_keys"])
    if "recipient_clocks" in run:
        add("run", "recipient clocks (one per block)", run["recipient_clocks"], rk["recipient_clocks"])
    if run.get("refusal_names_faulty_record"):
        faulty = [x.get("faulty_event") for x in adm["faults"] if x.get("kind") == "coverage_owner_undetermined"]
        add("run", "refusal names the faulty record", True,
            bool(refusal_text) and len(faulty) == 1 and f"coverage_confirmed {faulty[0]} " in refusal_text)
    own = {}
    for r in adm["ownership"]:
        own.setdefault(r["control"], {})[r["task_label"]] = r
    tasks = {(t["control"], t["label"]): t for t in adm["tasks"]}
    trace = {x["control"]: x for x in adm["admission"] or []}
    prefix = {x["control"]: x for x in adm["prefix_block_files"] or []}
    comp = {(r["control"], r["label"]): r for r in (adm["comparison"] or {}).get("rows", [])}
    faults = {}
    for x in adm["faults"]:
        faults.setdefault(x["control"], []).append(x)
    for control, want in exp["v37"]["blocks"].items():
        if "ownership" in want:
            add(control, "ownership classification per task", want["ownership"],
                {lab: r["classification"] for lab, r in sorted(own.get(control, {}).items())})
        if "credited" in want:
            add(control, "credited per task", want["credited"],
                {lab: tasks[(control, lab)]["credited"] for lab in sorted(want["credited"]) if (control, lab) in tasks})
        if "fault" in want:
            add(control, "declared fault (kind, owner), before block_start", want["fault"],
                [[x["kind"], x["task_label"], x["before_block_start"]] for x in faults.get(control, [])])
        if "faulty_record" in want:
            f = (faults.get(control) or [{}])[0]
            for k, v in want["faulty_record"].items():
                add(control, f"faulty record: {k}", v, f.get(k))
        tr = trace.get(control)
        for rule in L.RULES:
            if rule not in want:
                continue
            got = None if tr is None else tr["rules"][rule]
            for k, v in want[rule].items():
                if k == "owner_admits_nothing":
                    owner = (faults.get(control) or [{}])[0].get("task_label")
                    g = None if got is None or owner is None else got["tasks"][owner]["admitted_at_block_end"] == []
                elif k == "from_faulty_record_to_block_end":
                    f = (faults.get(control) or [{}])[0]
                    owner = f.get("task_label")
                    g = None if got is None or owner is None else (
                        got["tasks"][owner]["first_erroneous_moment"] == f.get("faulty_event")
                        and got["tasks"][owner]["erroneous_until_block_end"])
                else:
                    g = None if got is None else got.get(k)
                add(control, f"admission trace {rule}: {k}", v, g)
        if "prefix" in want:
            p = prefix.get(control) or {}
            for k, v in want["prefix"].items():
                if k == "reasons_equal_refusal":
                    add(control, "block file: prefix reason is the refusal text", v,
                        bool(refusal_text) and p.get("reasons") == [refusal_text])
                else:
                    add(control, f"block file: prefix {k}", v, p.get(k))
        for lab, diff in want.get("comparison_v37", {}).items():
            row = comp.get((control, lab))
            add(control, f"{lab}: fields of 3.7 differing from the reference", diff,
                None if row is None else row["differing"])
    return checks


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("evidence_dir")
    ap.add_argument("--set", choices=sorted(SETS), required=True)
    ap.add_argument("--only", help="comma-separated control names")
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
    check_scenario(scen)
    # this process only, as in 3.6: the version-3.4 programs write stand-v3.6, the wire checks follow the rule of
    # 3.6, block files are recounted by the base module of 3.6
    sc.FORMAT = V.FORMAT_V36
    ad36.install()
    RC.PY = BASE_PY + [str(HERE / "as_v36.py")]
    RC.E = V.M
    run_id, plan = RC36.build_plan(scen, RC.uid(), only)
    if only:
        # the first block run starts with the recipient started for the run (no restart before it)
        plan[0]["spec"] = {k: v for k, v in plan[0]["spec"].items() if k != "fresh_recipient"}
    out.mkdir(parents=False)
    (out / "journals").mkdir()
    (out / "scenario.json").write_bytes(raw)
    (out / "expected.json").write_bytes(exp_raw)
    co = Coordinator37(out, scen, raw, run_id, exp_raw, only)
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
    r36 = subprocess.run(BASE_PY + [str(HERE / "evaluate_v36.py"), str(out), "--out", str(out / "evaluation.json")],
                         cwd=str(HERE), capture_output=True, text=True, encoding="utf-8")
    sys.stdout.write(r36.stdout)
    refusal_text = None
    if r36.returncode == 2:
        line = next((x for x in r36.stderr.splitlines() if x.startswith("REFUSED: ")), "")
        refusal_text = line[len("REFUSED: "):] or None
        with open(out / "refusal_v36.txt", "x", encoding="utf-8", newline="\n") as f:
            f.write(r36.stderr)
    elif r36.returncode not in (0, 3):
        print(f"evaluate_v36.py ended with {r36.returncode}: {r36.stderr[-2000:]}", file=sys.stderr)
        return 1
    r37 = subprocess.run(BASE_PY + [str(HERE / "evaluate_v37.py"), str(out), "--out", str(out / "admission.json")],
                         cwd=str(HERE))
    if not (out / "admission.json").is_file():
        print("evaluate_v37.py wrote no admission.json", file=sys.stderr)
        return 1
    ev = json.loads((out / "evaluation.json").read_text(encoding="utf-8")) if r36.returncode in (0, 3) else None
    adm = json.loads((out / "admission.json").read_text(encoding="utf-8"))
    exp = _filter_only(json.loads(exp_raw.decode("utf-8")), only)
    checks = check_expectations(ev, adm, exp, {"evaluate_v36": r36.returncode, "evaluate_v37": r37.returncode},
                                refusal_text)
    ok = bool(checks) and all(c["ok"] for c in checks)
    with open(out / "expectations.json", "x", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps({"evidence_kind": adm["evidence_kind"], "expected_sha256": sha(exp_raw),
                            "set": a.set, "only": sorted(only) if only else None,
                            "evaluate_v36_exit": r36.returncode, "evaluate_v37_exit": r37.returncode,
                            "all_reproduced": ok, "checks": checks}, ensure_ascii=False, indent=1) + "\n")
    for c in checks:
        print(("OK  " if c["ok"] else "FAIL") + f" {c['block']}: {c['check']}: expected {c['expected']} got {c['got']}")
    print(f"{sum(c['ok'] for c in checks)}/{len(checks)} expectation checks reproduced")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
