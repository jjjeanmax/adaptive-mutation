#!/usr/bin/env python3
"""Common time scale check for protocol article1-access-control-final-1.

serve   - runs inside a container: a UDP server that answers every datagram
          with its own time.monotonic_ns().
measure - runs on the host: N exchanges.  For each exchange
              offset   = server_time - (t_send + t_receive) / 2
              half_rtt = (t_receive - t_send) / 2
          The smallest half_rtt is reported as the uncertainty, together with
          the offset of that exchange.

Protocol condition: uncertainty <= max_clock_uncertainty_s (0.005 s, passed
explicitly) and |offset| <= uncertainty + 1 ms (the containers and the host
are expected to read the same kernel clock).  Standard library only.
"""
from __future__ import annotations

import argparse
import json
import socket
import time

SAME_CLOCK_SLACK_NS = 1_000_000


def serve(host: str, port: int, duration_s: float, sock=None, ready=None) -> int:
    if sock is None:                       # a caller may pass an already bound socket
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((host, port))
    if ready is not None:
        ready.set()
    stop = time.monotonic() + duration_s
    answered = 0
    while True:
        remaining = stop - time.monotonic()
        if remaining <= 0:
            break
        sock.settimeout(min(remaining, 0.2))
        try:
            data, peer = sock.recvfrom(256)
        except socket.timeout:
            continue
        except OSError:
            continue
        reply = {"mono_ns": time.monotonic_ns(), "wall_ns": time.time_ns(),
                 "echo": data.decode("ascii", "replace")}
        sock.sendto(json.dumps(reply).encode("ascii"), peer)
        answered += 1
    sock.close()
    return answered


def measure(host: str, port: int, count: int, *, timeout_s: float = 0.5,
            startup_wait_s: float = 8.0, gap_s: float = 0.002,
            clock=time.monotonic_ns) -> list:
    """Return the list of exchange samples; lost exchanges are kept as such."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout_s)
    samples = []
    give_up = time.monotonic() + startup_wait_s
    seq = 0
    try:
        while len(samples) < count:
            seq += 1
            token = "p%d" % seq
            t_send = clock()
            try:
                sock.sendto(token.encode("ascii"), (host, port))
                while True:
                    data, _ = sock.recvfrom(512)
                    t_recv = clock()
                    reply = json.loads(data.decode("ascii"))
                    if reply.get("echo") == token:
                        break
            except (OSError, ValueError) as exc:
                if not any(s["ok"] for s in samples) and time.monotonic() < give_up:
                    time.sleep(0.1)       # the server may still be starting
                    continue
                samples.append({"seq": seq, "ok": False, "error": type(exc).__name__})
                continue
            samples.append({"seq": seq, "ok": True, "t_send_ns": t_send,
                            "t_recv_ns": t_recv, "server_mono_ns": reply["mono_ns"],
                            "server_wall_ns": reply.get("wall_ns"),
                            "half_rtt_ns": (t_recv - t_send) // 2,
                            "offset_ns": reply["mono_ns"] - (t_send + t_recv) // 2})
            time.sleep(gap_s)
    finally:
        sock.close()
    return samples


def evaluate(samples: list, max_uncertainty_ns: int,
             slack_ns: int = SAME_CLOCK_SLACK_NS) -> dict:
    good = [s for s in samples if s.get("ok")]
    out = {"exchanges": len(samples), "answered": len(good),
           "lost": len(samples) - len(good),
           "max_uncertainty_ns": max_uncertainty_ns, "same_clock_slack_ns": slack_ns,
           "uncertainty_ns": None, "offset_ns": None, "verdict": "fail",
           "reason": None}
    if not good:
        out["reason"] = "no exchange was answered"
        return out
    best = min(good, key=lambda s: s["half_rtt_ns"])
    offsets = sorted(s["offset_ns"] for s in good)
    out.update(uncertainty_ns=best["half_rtt_ns"], offset_ns=best["offset_ns"],
               offset_min_ns=offsets[0], offset_max_ns=offsets[-1],
               half_rtt_max_ns=max(s["half_rtt_ns"] for s in good))
    if best["half_rtt_ns"] > max_uncertainty_ns:
        out["reason"] = "uncertainty above the protocol limit"
    elif abs(best["offset_ns"]) > best["half_rtt_ns"] + slack_ns:
        out["reason"] = "offset larger than uncertainty plus slack: not one clock"
    else:
        out["verdict"] = "pass"
    return out


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)
    srv = sub.add_parser("serve")
    srv.add_argument("--host", default="0.0.0.0")
    srv.add_argument("--port", type=int, required=True)
    srv.add_argument("--duration-s", type=float, required=True)
    msr = sub.add_parser("measure")
    msr.add_argument("--host", required=True)
    msr.add_argument("--port", type=int, required=True)
    msr.add_argument("--count", type=int, required=True)
    msr.add_argument("--max-uncertainty-ns", type=int, required=True)
    args = parser.parse_args(argv)
    if args.cmd == "serve":
        serve(args.host, args.port, args.duration_s)
        return 0
    samples = measure(args.host, args.port, args.count)
    result = evaluate(samples, args.max_uncertainty_ns)
    print(json.dumps({"result": result, "samples": samples}, indent=2))
    return 0 if result["verdict"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
