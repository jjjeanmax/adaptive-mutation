"""Run the two control pairs as separate processes on 127.0.0.1 and recount them.

    python -X utf8 -B run_controls.py <new evidence dir> [--scenario FILE]

The evidence directory must not exist; it receives scenario.json (copy of the input),
journals/*.jsonl (one per process start; each process creates its own file exclusively),
evaluation.json (output of evaluate.py, run as a separate process) and expectations.json.
This process is the coordinator: its journal declares run_id, blocks and task identifiers,
which evaluate.py uses as the registry of allowed identifiers.
Exit 0 only if every expected result of the scenario is reproduced.
"""
from __future__ import annotations

import argparse
import json
import secrets
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import stand_common as sc  # noqa: E402

PY = [sys.executable, "-X", "utf8", "-B"]


def _start(script, args, stdin=False):
    p = subprocess.Popen(PY + [str(HERE / script)] + [str(a) for a in args],
                         stdout=subprocess.PIPE, stdin=subprocess.PIPE if stdin else subprocess.DEVNULL,
                         text=True, encoding="utf-8", cwd=str(HERE))
    box = []
    th = threading.Thread(target=lambda: box.append(p.stdout.readline()), daemon=True)
    th.start()
    th.join(timeout=15)
    line = box[0].strip() if box else ""
    if not line.startswith("READY"):
        p.kill()
        raise RuntimeError(f"{script} did not start (got {line!r})")
    parts = line.split()
    return p, (int(parts[1]) if len(parts) > 1 else None)


def _ids(run_id, block, side, operation):
    return {"run_id": run_id, "block": block, "session": f"s-{block}-{side}",
            "task": f"{block}-{side}", "operation": operation}


def check_expectations(ev: dict, scen: dict) -> list[dict]:
    checks = []

    def add(block, name, expected, got):
        checks.append({"block": block, "check": name, "expected": expected, "got": got, "ok": expected == got})

    pairs = {p["block"]: p for p in ev["pairs"]}
    tasks = {(t["key"]["block"], t["side"]): t for t in ev["tasks"]}
    for b in scen["blocks"]:
        name, p = b["block"], pairs.get(b["block"])
        if p is None:
            add(name, "pair present", True, False)
            continue
        exp = b["expected"]
        add(name, "regular outcome", exp["regular"], p["regular"])
        add(name, "additional outcome", exp["additional"], p["additional"])
        add(name, "norm of block", exp["norm_block"], p["norm_block"])
        add(name, "pair outcome", exp["pair"], p["pair_outcome"])
        add_t = tasks[(name, "additional")]
        reg_t = tasks[(name, "regular")]
        if exp["additional"] == "delivered":
            info = add_t.get("third_part_after_fourth_attempt") or {}
            add(name, "third part after the fourth attempt", True, info.get("after"))
            add(name, "third part at or before the deadline", True, info.get("before_or_at_deadline"))
        if b["delays"]:
            want = sorted(f"{p['run_id']}/{name}/{d['side']}/{d['req_seq']:03d}" for d in b["delays"])
            add(name, "violating requests = injected delays", want,
                sorted(v["request_id"] for v in p["violations"]))
            add(name, "each violation carries its task id", True,
                all(v["task"] == f"{name}-{v['side']}" for v in p["violations"]))
        if b["kill_recipient_after_ms"] is not None:
            add(name, "additional parts recorded before the loss", [1, 2], add_t.get("parts_distinct"))
            add(name, "additional observation covers deadline", False, add_t["coverage"]["covers_deadline"])
            third = reg_t.get("third_part") or {}
            last = add_t["coverage"]["last_observation_mono_ns"]
            add(name, "regular completed before the loss", True,
                bool(third) and last is not None and third["mono_ns"] < last)
    return checks


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("evidence_dir")
    ap.add_argument("--scenario", default=str(HERE / "scenario_controls.json"))
    a = ap.parse_args(argv)
    out = Path(a.evidence_dir)
    if out.exists():
        print(f"REFUSED: evidence directory exists: {out.name}", file=sys.stderr)
        return 2
    out.mkdir(parents=False)
    jdir = out / "journals"
    jdir.mkdir()
    raw = Path(a.scenario).read_bytes()
    (out / "scenario.json").write_bytes(raw)
    scen = json.loads(raw.decode("utf-8"))
    import hashlib
    run_id = "ctl-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)
    coord = sc.Journal(jdir / "coordinator.jsonl", "coordinator")
    coord.write("run_start", run_id=run_id, scenario_id=scen["scenario_id"],
                scenario_sha256=hashlib.sha256(raw).hexdigest(), python=sys.version.split()[0],
                platform=sys.platform)
    op = scen["operation"]
    for b in scen["blocks"]:
        for t in b["tasks"]:
            coord.write("declare", **_ids(run_id, b["block"], t["side"], op), side=t["side"])

    procs = []
    try:
        service, sport = _start("service.py", ["--journal", jdir / "service.jsonl"])
        procs.append(service)
        meter, mport = _start("meter.py", ["--journal", jdir / "meter.jsonl", "--service-port", sport,
                                           "--period-ms", scen["meter_period_ms"]])
        procs.append(meter)
        for b in scen["blocks"]:
            name = b["block"]
            rec, rport = _start("recipient.py", ["--journal", jdir / f"recipient-{name}.jsonl",
                                                 "--run-id", run_id, "--block", name])
            procs.append(rec)
            clients = []
            for t in b["tasks"]:
                lease = f"lease-{name}-{t['side']}-0"
                c, _ = _start("client.py", ["--scenario", out / "scenario.json", "--block", name,
                                            "--side", t["side"], "--run-id", run_id,
                                            "--recipient-port", rport, "--lease", lease,
                                            "--journal", jdir / f"client-{name}-{t['side']}.jsonl"], stdin=True)
                procs.append(c)
                clients.append(c)
            for d in b["delays"]:
                rid = f"{run_id}/{name}/{d['side']}/{d['req_seq']:03d}"
                sc.call(sport, {"type": "delay", "request_id": rid, "delay_ms": d["delay_ms"]})
                coord.write("delay_injected", run_id=run_id, block=name, request_id=rid, delay_ms=d["delay_ms"])
            for t in b["tasks"]:
                ids = _ids(run_id, name, t["side"], op)
                reply = sc.call(rport, {"type": "open", **ids, "side": t["side"],
                                        "lease": f"lease-{name}-{t['side']}-0"})
                if not reply or reply.get("status") != 200:
                    raise RuntimeError(f"open refused: {reply}")
                coord.write("open_acknowledged", **ids, side=t["side"], recipient_clock_id=reply["clock_id"],
                            recipient_open_mono_ns=reply["open_mono_ns"])
            t_open = time.monotonic_ns()
            tasks = [{"side": t["side"], **{k: v for k, v in _ids(run_id, name, t["side"], op).items()
                                            if k in ("session", "task", "operation")}} for t in b["tasks"]]
            box = []
            mth = threading.Thread(target=lambda: box.append(sc.call(
                mport, {"type": "block", "run_id": run_id, "block": name, "tasks": tasks,
                        "duration_ms": scen["block_ms"]}, timeout=scen["block_ms"] / 1000 + 15)), daemon=True)
            mth.start()
            for c in clients:
                c.stdin.write("GO\n")
                c.stdin.flush()
            coord.write("clients_go", run_id=run_id, block=name)
            killed = False
            if b["kill_recipient_after_ms"] is not None:
                sc.sleep_until(t_open + int(b["kill_recipient_after_ms"]) * 1_000_000)
                rec.kill()
                rec.wait(timeout=10)
                killed = True
                coord.write("recipient_killed", run_id=run_id, block=name,
                            after_open_ms=round((time.monotonic_ns() - t_open) / 1e6, 3))
            for c in clients:
                c.wait(timeout=20)
            sc.sleep_until(t_open + int(scen["block_ms"]) * 1_000_000)
            mth.join(timeout=scen["block_ms"] / 1000 + 20)
            if not box or not box[0] or box[0].get("status") != "done":
                raise RuntimeError(f"meter block {name} did not finish: {box}")
            if not killed:
                sc.call(rport, {"type": "stop"})
                rec.wait(timeout=10)
            coord.write("block_end", run_id=run_id, block=name)
        sc.call(mport, {"type": "stop"})
        meter.wait(timeout=10)
        sc.call(sport, {"type": "stop"})
        service.wait(timeout=10)
    finally:
        for p in procs:
            if p.poll() is None:
                p.kill()
                p.wait(timeout=10)
        coord.write("run_end", run_id=run_id)
        coord.close()

    r = subprocess.run(PY + [str(HERE / "evaluate.py"), str(out), "--out", str(out / "evaluation.json")],
                       cwd=str(HERE))
    if r.returncode != 0:
        print("evaluate.py failed", file=sys.stderr)
        return 1
    ev = json.loads((out / "evaluation.json").read_text(encoding="utf-8"))
    checks = check_expectations(ev, scen)
    ok = all(c["ok"] for c in checks)
    with open(out / "expectations.json", "x", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps({"evidence_kind": ev["evidence_kind"], "all_reproduced": ok, "checks": checks},
                           ensure_ascii=False, indent=1) + "\n")
    for c in checks:
        print(("OK  " if c["ok"] else "FAIL") + f" {c['block']}: {c['check']}: expected {c['expected']} got {c['got']}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
