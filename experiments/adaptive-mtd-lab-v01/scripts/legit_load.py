"""Legitimate workload generator for SLA measurements in the isolated lab."""
import csv
import os
import time
import urllib.request

TRIALS = int(os.getenv("TRIALS", "60"))
SLEEP = float(os.getenv("SLEEP", "0.5"))
TIMEOUT = float(os.getenv("TIMEOUT", "1.2"))
RUN_ID = os.getenv("RUN_ID") or time.strftime("%Y%m%d-%H%M%S")
OUT = os.getenv("OUT", f"/results/legit_{RUN_ID}.csv")

print(f"[legit] results = {OUT}")

with open(OUT, "w", newline="") as f:
    w = csv.writer(f)
    w.writerow(["ts_start", "ts_end", "step", "ok", "latency_ms", "error"])

    for i in range(TRIALS):
        t0 = time.time()
        ok = 0
        err = ""
        try:
            with urllib.request.urlopen("http://gateway:8080/resource", timeout=TIMEOUT) as r:
                r.read()
                ok = 1
        except Exception as e:
            err = type(e).__name__
        t1 = time.time()
        ms = (t1 - t0) * 1000
        w.writerow([round(t0, 6), round(t1, 6), i, ok, round(ms, 3), err])
        f.flush()
        print(i, "OK" if ok else "FAIL", round(ms, 1), err)
        time.sleep(SLEEP)
