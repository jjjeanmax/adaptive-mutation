"""Forecaster of the decision loop, format stand-v3.8 (pilot 76, PILOT76.md, sec. 2): the load of the delivery service
in the next 1000 ms, from the service's own count of the last 1000 ms.

    python -X utf8 -B forecaster_v38.py --mode MODE --journal-dir DIR --service HOST:PORT --capacity N
        --interval-rule JSON [--host-label LABEL]

Declared parameters (parameters of the plan, fixed before the trial run; recorded in the start record):
  capacity       C, the declared capacity of the service: a number of accept records in 1000 ms (int >= 1)
  interval rule  {"name": "count_sqrt", "z_tenths": Z, "min_half_width_accepts": M} with ints Z >= 0, M >= 0
Message (from the controller): {"type": "forecast", "run_id", "block"} (exact key set, 32 lowercase hex).  The
forecaster sends the service the message count (service_v38: run_id, block and a fresh count_id) and receives n, the
number of the service's accept records with read_perf_ns in [t - 1000 ms, t) on the service clock.  The forecast for
the next 1000 ms (forecast_of, integers only):
  point          n accept records (the count of the last 1000 ms is the forecast of the next 1000 ms)
  value          round(1000 * n / C) permille of the capacity, halves rounded up: (2000 n + C) // (2 C)
  interval       h = max(M, ceil(Z * sqrt(n) / 10)); [max(0, n - h), n + h] accept records, in permille
                 [floor(1000 * low / C), ceil(1000 * high / C)]
  side           high if value >= 500 (loop_v35.LOAD_THRESHOLD_PERMILLE), else low
The forecaster is not told the target side of the block (it is in the coordinator's closed table only): a forecast on
the other side of the threshold than the plan intends is recorded and passed on as computed, never corrected.  The
horizon is [replied_perf_ns of the service's count_answer, + 1000 ms) on the same service clock; the actual number of
accept records in it (adapter_v38.horizon_accepts) is compared with the interval by the checker, in accept records:
covered iff low <= actual <= high (coverage_of).
Records (journal <clock_id>.jsonl in DIR, role forecaster, a loop journal with its own clock; no address):
  load_forecast    run_id, block, forecast_id, count_id, service_clock_id, count_seq, request_perf_ns, window_ns,
                   accepts, capacity_accepts, interval_rule, point_accepts, interval_low_accepts, interval_high_accepts,
                   value_permille, interval_low_permille, interval_high_permille, threshold_permille, side,
                   horizon_ms, message_sha256 (of the forecast line)
  forecast_failed  run_id, block, forecast_id, count_id, reason, reply_status, message_sha256: the service gave no
                   valid count; the reply is 502 and the controller makes no decision (decide_refused)
  reject           kind, reason, message_sha256 (a malformed message, answered 400)
Reply: {"status": "ok", clock_id, forecast_id, value_permille, interval_low_permille, interval_high_permille,
point_accepts, interval_low_accepts, interval_high_accepts, side, horizon_ms, count_id, count_seq, service_clock_id,
window_ns, capacity_accepts, interval_rule}.
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
import uuid
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
import adapter_v3 as ad  # noqa: E402
import loop_v35 as LP  # noqa: E402  (LOAD_THRESHOLD_PERMILLE; unchanged)
import service_v38 as SV  # noqa: E402  (make_count)
import stand_common_v3 as sc  # noqa: E402

FORMAT_V38 = "stand-v3.8"
ROLE = "forecaster"
FORECAST_KEYS = frozenset({"type", "run_id", "block"})
HORIZON_MS = 1000
WINDOW_NS = 1_000_000_000
THRESHOLD = LP.LOAD_THRESHOLD_PERMILLE
RULE_NAME = "count_sqrt"
COUNT_TIMEOUT_S = 5.0
_KIND = re.compile(r"[a-z_]{1,32}")


def check_rule(rule) -> str | None:
    """None if rule is a declared interval rule, else the reason."""
    if type(rule) is not dict or set(rule) != {"name", "z_tenths", "min_half_width_accepts"}:
        return "interval rule keys"
    if rule["name"] != RULE_NAME:
        return "interval rule name"
    for k in ("z_tenths", "min_half_width_accepts"):
        if type(rule[k]) is not int or rule[k] < 0:
            return f"interval rule {k}"
    return None


def check_capacity(c) -> str | None:
    return None if type(c) is int and c >= 1 else "capacity"


def half_width(n: int, rule: dict) -> int:
    """h = max(M, ceil(Z * sqrt(n) / 10)) in exact integer arithmetic: ceil(sqrt(Z^2 n) / 10) = ceil(ceil(sqrt(Z^2
    n)) / 10)."""
    x = rule["z_tenths"] ** 2 * n
    s = math.isqrt(x)
    if s * s < x:
        s += 1
    return max(rule["min_half_width_accepts"], -(-s // 10))


def forecast_of(n: int, capacity: int, rule: dict) -> dict:
    """The forecast for the next 1000 ms from n accept records of the last 1000 ms (see the module docstring)."""
    if type(n) is not int or n < 0:
        raise ValueError("n must be an int >= 0")
    for why in (check_capacity(capacity), check_rule(rule)):
        if why:
            raise ValueError(why)
    h = half_width(n, rule)
    low, high = max(0, n - h), n + h
    value = (2000 * n + capacity) // (2 * capacity)
    return {"point_accepts": n, "interval_low_accepts": low, "interval_high_accepts": high, "value_permille": value,
            "interval_low_permille": (1000 * low) // capacity, "interval_high_permille": -(-(1000 * high) // capacity),
            "threshold_permille": THRESHOLD, "side": "high" if value >= THRESHOLD else "low",
            "capacity_accepts": capacity, "interval_rule": rule["name"], "horizon_ms": HORIZON_MS}


def coverage_of(forecast: dict, actual_accepts) -> str:
    """'covered' iff the actual number of accept records of the horizon lies in the interval (accept records),
    'not_covered' otherwise, 'unknown' when the number is not known (None)."""
    if actual_accepts is None:
        return "unknown"
    return ("covered" if forecast["interval_low_accepts"] <= actual_accepts <= forecast["interval_high_accepts"]
            else "not_covered")


def error_accepts(forecast: dict, actual_accepts):
    """PILOT76.md, sec. 5 (errors): the forecast as a number of accept records (the point n) minus the actual number of
    the horizon; None when the actual number is not known."""
    return None if actual_accepts is None else forecast["point_accepts"] - actual_accepts


def make_forecast(run_id: str, block: str) -> dict:
    return {"type": "forecast", "run_id": run_id, "block": block}


def check_forecast(msg) -> str | None:
    if type(msg) is not dict or set(msg) != FORECAST_KEYS or msg.get("type") != "forecast":
        return "forecast keys"
    if not all(ad.opaque(msg[k]) for k in ("run_id", "block")):
        return "identifier is not 32 lowercase hex"
    return None


class Forecaster:
    def __init__(self, j: sc.Journal, service: tuple, capacity: int, rule: dict, label=None):
        self.j, self.service, self.capacity, self.rule, self.label = j, service, capacity, rule, label

    def reject(self, msg, raw, reason: str) -> dict:
        kind = msg.get("type") if isinstance(msg, dict) else None
        kind = kind if type(kind) is str and _KIND.fullmatch(kind) else "invalid"
        rec = self.j.write("reject", kind=kind, reason=reason, message_sha256=sc.sha256_text(raw))
        return {"status": 400, "error": reason, "reject_seq": rec["seq"], "clock_id": self.j.clock_id}

    def handle(self, msg, raw, server):
        kind = msg.get("type")
        if kind == "hello":
            return sc.hello(self.j, ROLE, self.label)
        if kind == "stop":
            sc.stop_server_later(server)
            return {"status": "ok"}
        if kind != "forecast":
            return self.reject(msg, raw, "message type")
        why = check_forecast(msg)
        if why:
            return self.reject(msg, raw, why)
        return self.forecast(msg, raw)

    def forecast(self, msg: dict, raw: str) -> dict:
        j = self.j
        run_id, block = msg["run_id"], msg["block"]
        fid, cid = uuid.uuid4().hex, uuid.uuid4().hex
        try:
            r = sc.call(self.service, SV.make_count(run_id, block, cid), timeout=COUNT_TIMEOUT_S)
            status = r.get("status") if type(r) is dict else "no_reply" if r is None else "bad_reply"
        except (OSError, ValueError) as exc:
            r, status = None, f"connection:{type(exc).__name__}"
        good = (type(r) is dict and r.get("status") == "ok" and r.get("count_id") == cid
                and (r.get("run_id"), r.get("block")) == (run_id, block) and type(r.get("accepts")) is int
                and r["accepts"] >= 0 and type(r.get("count_seq")) is int and type(r.get("clock_id")) is str
                and r.get("window_ns") == WINDOW_NS and type(r.get("request_perf_ns")) is int)
        if not good:
            rec = j.write("forecast_failed", run_id=run_id, block=block, forecast_id=fid, count_id=cid,
                          reason="no valid count of the service", reply_status=status,
                          message_sha256=sc.sha256_text(raw))
            return {"status": 502, "error": "no valid count of the service", "clock_id": j.clock_id,
                    "forecast_id": fid, "failed_seq": rec["seq"]}
        f = forecast_of(r["accepts"], self.capacity, self.rule)
        rec = j.write("load_forecast", run_id=run_id, block=block, forecast_id=fid, count_id=cid,
                      service_clock_id=r["clock_id"], count_seq=r["count_seq"], request_perf_ns=r["request_perf_ns"],
                      window_ns=r["window_ns"], accepts=r["accepts"], **f, message_sha256=sc.sha256_text(raw))
        return {"status": "ok", "clock_id": j.clock_id, "forecast_id": fid, "forecast_seq": rec["seq"],
                "count_id": cid, "count_seq": r["count_seq"], "service_clock_id": r["clock_id"],
                "window_ns": r["window_ns"], **f}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="forecaster_v38")
    ap.add_argument("--mode", required=True)
    ap.add_argument("--journal-dir", required=True)
    ap.add_argument("--service", required=True)
    ap.add_argument("--capacity", required=True, type=int)
    ap.add_argument("--interval-rule", required=True)
    ap.add_argument("--host-label", default=sc.LOOPBACK_LABEL)
    a = ap.parse_args(argv)
    rule = json.loads(a.interval_rule)
    why = check_capacity(a.capacity) or check_rule(rule)
    if why:
        print(f"REFUSED: {why}", file=sys.stderr)
        return 2
    sc.FORMAT = FORMAT_V38           # this process only
    mode = sc.check_mode(a.mode)
    label = sc.check_label(a.host_label)
    jdir = Path(a.journal_dir)
    if not jdir.is_dir():
        raise SystemExit("journal directory does not exist")
    sc.require_fresh_dir(jdir, ROLE)
    service = sc.parse_addr(a.service)
    clock = sc.new_clock_id(ROLE)
    box = {}

    def on_ready(port):
        j = sc.Journal(jdir / f"{clock}.jsonl", ROLE, mode, clock_id=clock, host_label=label,
                       capacity_accepts=a.capacity, interval_rule=rule, threshold_permille=THRESHOLD,
                       horizon_ms=HORIZON_MS, count_window_ns=WINDOW_NS)
        box["obj"] = Forecaster(j, service, a.capacity, rule, label)

    server = sc.serve((sc.LOCAL_HOST, 0), lambda m, raw, s: box["obj"].handle(m, raw, s), on_ready=on_ready)
    try:
        server.serve_forever(poll_interval=0.05)
    finally:
        server.server_close()
        box["obj"].j.finish()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
