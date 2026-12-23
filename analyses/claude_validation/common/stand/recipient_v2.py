"""Final recipient of task parts, version 2 (one process serves a whole run).

    python -X utf8 -B node_v2.py --role recipient --journal-dir DIR [--bind HOST:PORT]
    (bind address also from STAND_BIND; default 127.0.0.1 with an ephemeral port)

Records only what it receives itself, on its own clocks (stand_common_v2).  Journal
<clock_id>.jsonl in DIR (clock_id = recipient-<random>).  Events:
  start      clock information; previous_clock_id = the recipient start recorded before this one
             in DIR (file recipient.boot), so every restart is visible as a chain of starts
  open       a task registered by the coordinator ('open' message, adapter_v2); ids and
             operation_type only - no side, no condition, no block number
  refusal    an attempt with a stale lease, answered 410 (tick, part)
  renewal    a new lease issued (tick)
  part       a part received (part 1..3, tick, payload_sha256 and payload_bytes computed here);
             the reply carries ack_seq = seq of this record, sent only after its fsync
  probe      write-channel probe of one part slot (part 1..3, probe_id); acknowledged like a part
  reject     a message that was not accepted (kind, reason, the identifiers it carried, part,
             payload_sha256): invalid 'open', duplicate 'open', unknown task, part number not 1..3
  heartbeat  every heartbeat_ms on the perf_counter schedule (hb counter, number of open tasks)
  close      graceful stop
Control messages: hello, journals (returns this role's journals in DIR), stop, restart
(simulated restart: the process starts a successor with the same arguments on the same port and
ends at once; with graceful=true it records close first, otherwise nothing is recorded, as after
a crash).  The successor keeps no task state: messages for earlier tasks are rejected.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import subprocess
import sys
import threading
import time
from pathlib import Path

import adapter_v2 as ad
import stand_common_v2 as sc

ROLE = "recipient"
BOOT_FILE = "recipient.boot"


def _read_previous(directory: Path) -> str | None:
    p = directory / BOOT_FILE
    if not p.is_file():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))["clock_id"]
    except (ValueError, KeyError):
        return "unreadable"


def _write_boot(directory: Path, clock_id: str) -> None:
    tmp = directory / (BOOT_FILE + ".tmp")
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps({"clock_id": clock_id}) + "\n")
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, directory / BOOT_FILE)


def _spawn_successor(bind_host: str, port: int, delay_ms: int) -> None:
    argv = [sys.executable] + list(sys.orig_argv[1:]) + [
        "--bind", sc.format_addr((bind_host, port)), "--start-delay-ms", str(int(delay_ms))]
    kw = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL,
          "close_fds": True}
    if os.name == "nt":
        kw["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS
    else:
        kw["start_new_session"] = True
    subprocess.Popen(argv, **kw)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="recipient")
    ap.add_argument("--journal-dir", required=True)
    ap.add_argument("--bind")
    ap.add_argument("--heartbeat-ms", type=int, default=100)
    ap.add_argument("--start-delay-ms", type=int, default=0)
    args = ap.parse_args(argv)
    jdir = Path(args.journal_dir)
    if not jdir.is_dir():
        raise SystemExit("journal directory does not exist")
    if not (jdir / BOOT_FILE).is_file():
        sc.require_fresh_dir(jdir, ROLE)   # a first start; a restart finds the boot file of its predecessor
    bind = sc.addr_from(args.bind, "STAND_BIND", f"{sc.LOCAL_HOST}:0")
    if args.start_delay_ms > 0:
        time.sleep(args.start_delay_ms / 1000)

    lock = threading.Lock()
    tasks: dict[tuple, dict] = {}
    stop = threading.Event()
    box: dict = {}

    def ids_of(msg):
        return {k: msg[k] for k in ad.TASK_IDS if isinstance(msg.get(k), str)}

    def key_of(msg):
        return tuple(msg.get(k) for k in ad.TASK_IDS)

    def reject(msg, reason, status, **extra):
        j = box["j"]
        rec = j.write("reject", kind=str(msg.get("type")), reason=reason, **ids_of(msg), **extra)
        return {"status": status, "error": reason, "ack_seq": rec["seq"], "clock_id": j.clock_id}

    def do_restart(graceful: bool, delay_ms: int):
        time.sleep(0.05)  # let the reply leave first
        j = box["j"]
        if graceful:
            stop.set()
            j.finish(reason="planned restart")
        _spawn_successor(bind[0], box["port"], delay_ms)
        os._exit(0)

    def handle(msg, server):
        j = box["j"]
        kind = msg.get("type")
        if kind == "hello":
            return sc.hello(j, ROLE)
        if kind == "journals":
            return {"status": 200, "journals": sc.role_journals(jdir, ROLE)}
        if kind == "stop":
            out = {"status": 200}
            if msg.get("return_journals"):
                stop.set()
                j.finish(reason="stop")
                out["journals"] = sc.role_journals(jdir, ROLE)
            sc.stop_server_later(server)
            return out
        if kind == "restart":
            threading.Thread(target=do_restart, args=(bool(msg.get("graceful")), int(msg.get("successor_delay_ms", 0))),
                             daemon=True).start()
            return {"status": 200}
        with lock:
            if kind == "open":
                why = ad.check_open(msg)
                if why:
                    return reject(msg, why, 400)
                k = key_of(msg)
                if k in tasks:
                    return reject(msg, "already open", 409)
                rec = j.write("open", **ids_of(msg), operation_type=msg["operation_type"])
                tasks[k] = {"lease": msg["lease"]}
                return {"status": 200, "clock_id": j.clock_id, "ack_seq": rec["seq"]}
            if kind not in ("renew", "attempt", "probe"):
                return reject(msg, "message type", 400)
            k = key_of(msg)
            t = tasks.get(k)
            part = msg.get("part")
            payload = msg.get("payload")
            extra = {}
            if part is not None:
                extra["part"] = part
            if msg.get("tick") is not None:
                extra["tick"] = msg.get("tick")
            if isinstance(payload, str):
                extra["payload_sha256"] = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            if t is None:
                return reject(msg, "task not open", 404, **extra)
            if kind == "renew":
                t["lease"] = "lease-" + secrets.token_hex(4)
                rec = j.write("renewal", **ids_of(msg), tick=int(msg["tick"]))
                return {"status": 200, "lease": t["lease"], "ack_seq": rec["seq"], "clock_id": j.clock_id}
            if not isinstance(part, int) or isinstance(part, bool) or part not in (1, 2, 3):
                return reject(msg, "part number", 400, **extra)
            if kind == "probe":
                rec = j.write("probe", **ids_of(msg), part=part, probe_id=str(msg.get("probe_id")))
                return {"status": 200, "ack_seq": rec["seq"], "clock_id": j.clock_id}
            tick = int(msg["tick"])
            if msg.get("lease") != t["lease"]:
                rec = j.write("refusal", **ids_of(msg), tick=tick, part=part, status=410)
                return {"status": 410, "ack_seq": rec["seq"], "clock_id": j.clock_id}
            data = payload.encode("utf-8") if isinstance(payload, str) else b""
            rec = j.write("part", **ids_of(msg), tick=tick, part=part,
                          payload_sha256=hashlib.sha256(data).hexdigest(), payload_bytes=len(data))
            return {"status": 200, "ack_seq": rec["seq"], "clock_id": j.clock_id}

    def heartbeat():
        j = box["j"]
        period = args.heartbeat_ms * 1_000_000
        t0 = time.perf_counter_ns()
        n = 0
        while not stop.is_set():
            n += 1
            with lock:
                open_tasks = len(tasks)
            try:
                j.write("heartbeat", hb=n, open_tasks=open_tasks)
            except ValueError:  # journal closed during a planned restart
                return
            sc.sleep_until_perf(t0 + n * period)

    def on_ready(port):
        box["port"] = port
        clock_id = sc.new_clock_id(ROLE)
        previous = _read_previous(jdir)
        box["j"] = sc.Journal(jdir / f"{clock_id}.jsonl", ROLE, clock_id=clock_id,
                              previous_clock_id=previous, heartbeat_ns=args.heartbeat_ms * 1_000_000)
        _write_boot(jdir, clock_id)

    server = sc.serve(bind, handle, on_ready=on_ready, retry_s=15.0)
    hb = threading.Thread(target=heartbeat, daemon=True)
    hb.start()
    try:
        server.serve_forever(poll_interval=0.05)
    finally:
        stop.set()
        hb.join(timeout=1.0)
        server.server_close()
        box["j"].finish(reason="stop")
    return 0


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    raise SystemExit(main())
