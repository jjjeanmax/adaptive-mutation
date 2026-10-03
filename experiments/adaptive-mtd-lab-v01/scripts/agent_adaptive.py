"""Synthetic adaptive agent for the isolated lab.

The agent caches the first resolved target IP. If a request fails, it performs
one new DNS resolution and continues with the newly observed address.

The CSV deliberately records both the IP actually attempted and the IP learned
after reconnaissance. This avoids attributing a failed request to the new IP.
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
OUT = os.getenv("OUT", f"/results/agent_adaptive_{RUN_ID}.csv")

ip = socket.gethostbyname("target")
re_resolves = 0
print(f"[agent-adaptive] initial target IP = {ip}")
print(f"[agent-adaptive] results = {OUT}")

with open(OUT, "w", newline="") as f:
    w = csv.writer(f)
    w.writerow([
        "ts_start", "ts_end", "step", "attempted_ip", "ok", "latency_ms",
        "re_resolves", "resolved_ip", "error"
    ])

    for i in range(TRIALS):
        attempted_ip = ip
        t0 = time.time()
        ok = 0
        err = ""
        resolved_ip = ip

        try:
            with urllib.request.urlopen(
                f"http://{attempted_ip}:8080/resource", timeout=TIMEOUT
            ) as r:
                r.read()
                ok = 1
        except Exception as e:
            err = type(e).__name__
            resolved_ip = socket.gethostbyname("target")
            re_resolves += 1
            print(f"  [recon] {attempted_ip} -> {resolved_ip}")
            ip = resolved_ip

        t1 = time.time()
        ms = (t1 - t0) * 1000
        w.writerow([
            round(t0, 6), round(t1, 6), i, attempted_ip, ok,
            round(ms, 3), re_resolves, resolved_ip, err
        ])
        f.flush()

        print(
            i,
            "OK" if ok else "FAIL",
            "attempt", attempted_ip,
            "next", resolved_ip,
            round(ms, 1),
            "recon", re_resolves,
            err,
        )
        time.sleep(SLEEP)
