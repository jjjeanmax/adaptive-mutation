"""Synthetic autonomous-agent baseline.
Caches the first resolved IP, representing stale infrastructure knowledge.
Only talks to the isolated lab service /resource.
"""
import socket, urllib.request, time, csv, os

OUT = "/results/agent_cached.csv"
TRIALS = int(os.getenv("TRIALS", "20"))
SLEEP = float(os.getenv("SLEEP", "1"))
ip = socket.gethostbyname("target")
print(f"[agent-cached] initial target IP = {ip}")
with open(OUT, "w", newline="") as f:
    w = csv.writer(f); w.writerow(["ts","step","ip","ok","latency_ms","error"])
    for i in range(TRIALS):
        t0 = time.time(); ok=0; err=""
        try:
            with urllib.request.urlopen(f"http://{ip}:8080/resource", timeout=.8) as r:
                r.read(); ok=1
        except Exception as e:
            err=type(e).__name__
        ms=(time.time()-t0)*1000
        w.writerow([time.time(),i,ip,ok,round(ms,3),err]); f.flush()
        print(i, "OK" if ok else "FAIL", ip, round(ms,1), err)
        time.sleep(SLEEP)
