"""Final recipient of task parts, version 3.1 (one process serves a whole run in one mode).

    python -X utf8 -B node_v3.py --role recipient --mode MODE --journal-dir DIR [--bind HOST:PORT]
        [--host-label LABEL]
    (bind address also from STAND_BIND, default 127.0.0.1 with an ephemeral port; host label also
     from STAND_HOST_LABEL)

Records only what it receives itself, on its own clocks (stand_common_v3).  The task time is
measured on the monotonic clock of this process from the open record (open_mono_ns); the deadline
is 3000 ms.  Journal <clock_id>.jsonl in DIR.  Events:
  start            clock information; previous_clock_id (chain of restarts, file recipient.boot);
                   deadline_ns, heartbeat_ns, host_label
  open             a task registered by an 'open' message (adapter_v3): five coordinates,
                   operation_type and the SHA-256 of the received line; the reply carries status,
                   the five coordinates, clock_id and open_mono_ns (= mono_ns of this record)
  refusal          an attempt with a stale lease, answered 410 (tick, part)
  renewal          a new lease issued (tick)
  part             a part received (part, tick, payload_sha256 and payload_bytes computed here)
  probe            write-channel probe of one part slot (part, probe_id)
  reject           a message that was not accepted (kind, reason, carried identifiers)
  heartbeat        every heartbeat_ms on the perf_counter schedule; scope = the [run_id, block]
                   pairs of the tasks under supervision (opened, deadline not yet covered), so
                   every heartbeat is bound to its run and block
  deadline_covered written right after the first heartbeat of a task's scope whose monotonic
                   distance D from the open satisfies D - u >= deadline (u = monotonic
                   resolution): supervision reached the deadline inclusive; the task leaves the
                   supervision.  covering_seq = that heartbeat, since_open_mono_ns = D
  close            graceful stop
  cut              version 3.3: the boundary of this journal for one block (run_id, block, cut_id),
                   written on the coordinator's request; the reply names its seq (Codex message 38)
Requests that are not recorded: hello, journals, stop, restart (test fault, as in version 2; a
graceful restart writes its close record first and its reply carries close_seq) and
await_coverage (waits until the deadline_covered record of a task exists and replies with it).
Version 3.4: the start record carries clock_source (stand_common_v3); a cut and the close record of a
planned graceful restart are boundaries, their replies carry the chain digest (from_bytes,
to_bytes, previous_chain_sha256, chain_sha256); 'segment' returns the bytes of a closed segment of a
recipient journal in DIR (also of a predecessor's journal) and is not recorded.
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

import adapter_v3 as ad
import stand_common_v3 as sc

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
    ap.add_argument("--mode", required=True)
    ap.add_argument("--bind")
    ap.add_argument("--heartbeat-ms", type=int, default=100)
    ap.add_argument("--start-delay-ms", type=int, default=0)
    ap.add_argument("--host-label")
    args = ap.parse_args(argv)
    mode = sc.check_mode(args.mode)
    label = sc.host_label_from(args.host_label)
    jdir = Path(args.journal_dir)
    if not jdir.is_dir():
        raise SystemExit("journal directory does not exist")
    if not (jdir / BOOT_FILE).is_file():
        sc.require_fresh_dir(jdir, ROLE)   # a first start; a restart finds the boot file of its predecessor
    bind = sc.addr_from(args.bind, "STAND_BIND", f"{sc.LOCAL_HOST}:0")
    if args.start_delay_ms > 0:
        time.sleep(args.start_delay_ms / 1000)
    deadline_ns = sc.DEADLINE_MS * 1_000_000

    lock = threading.Lock()
    covered_cv = threading.Condition()
    tasks: dict[tuple, dict] = {}
    supervised: dict[tuple, dict] = {}
    covered: dict[tuple, dict] = {}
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

    def await_coverage(msg):
        k = key_of(msg)
        if not all(ad.opaque(x) for x in k):
            return {"status": 400, "error": "identifiers"}
        timeout = min(max(int(msg.get("timeout_ms", 0)), 0), 60_000) / 1000
        end = time.monotonic() + timeout
        with covered_cv:
            while k not in covered:
                with lock:
                    known = k in tasks
                if not known:
                    return {"status": 404, "error": "task not open", "clock_id": box["j"].clock_id}
                rest = end - time.monotonic()
                if rest <= 0 or stop.is_set():
                    return {"status": "pending", **dict(zip(ad.TASK_IDS, k)), "clock_id": box["j"].clock_id}
                covered_cv.wait(min(rest, 0.05))
            c = covered[k]
        return {"status": "covered", **dict(zip(ad.TASK_IDS, k)), "clock_id": box["j"].clock_id,
                "covered_seq": c["seq"], "covering_seq": c["covering_seq"],
                "since_open_mono_ns": c["since_open_mono_ns"]}

    def handle(msg, raw, server):
        j = box["j"]
        kind = msg.get("type")
        if kind == "hello":
            return sc.hello(j, ROLE, label)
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
            graceful = bool(msg.get("graceful"))
            out = {"status": 200, "clock_id": j.clock_id}
            if graceful:
                # version 3.3: a planned graceful restart writes its close record before the reply, and the
                # reply names that record: the boundary of this journal, confirmed to the coordinator
                stop.set()
                rec, b = j.finish_boundary(reason="planned restart")
                if rec is not None:
                    out["close_seq"] = rec["seq"]
                    out.update(b)     # version 3.4: digest of the segment closed by this close record
            threading.Thread(target=do_restart, args=(graceful, int(msg.get("successor_delay_ms", 0))),
                             daemon=True).start()
            return out
        if kind == "cut":       # version 3.3: boundary of this journal for one block (Codex message 38)
            return sc.cut(j, msg)
        if kind == "await_coverage":
            return await_coverage(msg)
        if kind == "segment":   # version 3.4: bytes of a closed segment (not recorded)
            return sc.segment(jdir, ROLE, msg)
        if kind == "alive":
            # causal liveness (Codex message 34): the coordinator sends a fresh probe_id after the coverage
            # confirmations; the record on this clock and the reply both carry it
            ids = {f: msg.get(f) for f in ("run_id", "block", "probe_id")}
            if not all(isinstance(v, str) and ad.opaque(v) for v in ids.values()):
                return {"status": 400, "error": "identifiers", "clock_id": j.clock_id}
            rec = j.write("alive_probe", **ids)
            return {"status": 200, "clock_id": j.clock_id, "probe_id": ids["probe_id"], "alive_seq": rec["seq"]}
        with lock:
            if kind == "open":
                why = ad.check_open(msg)
                if why:
                    return reject(msg, why, 400)
                k = key_of(msg)
                if k in tasks:
                    return reject(msg, "already open", 409)
                rec = j.write("open", **ids_of(msg), operation_type=msg["operation_type"],
                              message_sha256=sc.sha256_text(raw))
                tasks[k] = {"lease": msg["lease"]}
                supervised[k] = {"open_mono_ns": rec["mono_ns"], "open_seq": rec["seq"]}
                return {"status": 200, **ids_of(msg), "clock_id": j.clock_id, "open_mono_ns": rec["mono_ns"]}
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
                t["lease"] = secrets.token_hex(16)
                rec = j.write("renewal", **ids_of(msg), tick=int(msg["tick"]))
                return {"status": 200, "lease": t["lease"], "ack_seq": rec["seq"], "clock_id": j.clock_id}
            if type(part) is not int or part not in (1, 2, 3):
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
        u = j.mono_resolution_ns
        period = args.heartbeat_ms * 1_000_000
        t0 = time.perf_counter_ns()
        n = 0
        while not stop.is_set():
            n += 1
            done = []
            with lock:
                scope = sorted({(k[0], k[1]) for k in supervised})
                try:
                    rec = j.write("heartbeat", hb=n, scope=[list(s) for s in scope])
                    for k, s in sorted(supervised.items()):
                        d = rec["mono_ns"] - s["open_mono_ns"]
                        if d - u >= deadline_ns:
                            c = j.write("deadline_covered", **dict(zip(ad.TASK_IDS, k)), open_seq=s["open_seq"],
                                        covering_seq=rec["seq"], since_open_mono_ns=d)
                            done.append((k, {"seq": c["seq"], "covering_seq": rec["seq"], "since_open_mono_ns": d}))
                except ValueError:  # journal closed during a planned restart or a stop
                    return
                for k, c in done:
                    del supervised[k]
            if done:
                with covered_cv:
                    covered.update(done)
                    covered_cv.notify_all()
            sc.sleep_until_perf(t0 + n * period)

    def on_ready(port):
        box["port"] = port
        clock_id = sc.new_clock_id(ROLE)
        previous = _read_previous(jdir)
        box["j"] = sc.Journal(jdir / f"{clock_id}.jsonl", ROLE, mode, clock_id=clock_id,
                              previous_clock_id=previous, heartbeat_ns=args.heartbeat_ms * 1_000_000,
                              deadline_ns=deadline_ns, host_label=label)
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
