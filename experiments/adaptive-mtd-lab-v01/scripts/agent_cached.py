"""Synthetic cached-knowledge agent for the isolated lab.

The agent resolves `target` once and deliberately keeps using that IP. This
models stale infrastructure knowledge after a mutation.
"""
import csv
import os
import socket
import time
import urllib.request

TRIALS = int(os.getenv("TRIALS", "20"))
SLEEP = float(os.getenv("SLEEP", "1"))
TIMEOUT = float(os.getenv("TIMEOUT", "0.8"))
RUN_ID = os.getenv("RUN_ID") or time.strftime("%Y%m%d-%H%M%S")
OUT = os.getenv("OUT", f"/results/agent_cached_{RUN_ID}.csv")

ip = socket.gethostbyname("target")
print(f"[agent-cached] initial target IP = {ip}")
print(f"[agent-cached] results = {OUT}")

with open(OUT, "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["ts_start", "ts_end", "step", "attempted_ip", "ok", "latency_ms", "error"])

    for i in range(TRIALS):
        t0 = time.time()
        ok = 0
        err = ""

        try:
            with urllib.request.urlopen(
                f"http://{ip}:8080/resource", timeout=TIMEOUT
            ) as r:
                r.read()
                ok = 1
        except Exception as e:
            err = type(e).__name__

        t1 = time.time()
        ms = (t1 - t0) * 1000
        w.writerow([round(t0, 6), round(t1, 6), i, ip, ok, round(ms, 3), err])
        f.flush()
        print(i, "OK" if ok else "FAIL", ip, round(ms, 1), err)
        time.sleep(SLEEP)
