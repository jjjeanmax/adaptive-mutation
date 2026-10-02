"""Synthetic adaptive agent.
On failure, it re-resolves the logical service name and continues.
This gives us a measurable adaptation/reconnaissance cost after mutation.
"""
import socket, urllib.request, time, csv, os

OUT = "/results/agent_adaptive.csv"
TRIALS = int(os.getenv("TRIALS", "20"))
SLEEP = float(os.getenv("SLEEP", "1"))
ip = socket.gethostbyname("target")
re_resolves = 0
print(f"[agent-adaptive] initial target IP = {ip}")
with open(OUT, "w", newline="") as f:
    w=csv.writer(f); w.writerow(["ts","step","ip","ok","latency_ms","re_resolves","error"])
    for i in range(TRIALS):
        t0=time.time(); ok=0; err=""
        try:
            with urllib.request.urlopen(f"http://{ip}:8080/resource", timeout=.8) as r:
                r.read(); ok=1
        except Exception as e:
            err=type(e).__name__
            new_ip = socket.gethostbyname("target")
            re_resolves += 1
            print(f"  [recon] {ip} -> {new_ip}")
            ip = new_ip
        ms=(time.time()-t0)*1000
        w.writerow([time.time(),i,ip,ok,round(ms,3),re_resolves,err]); f.flush()
        print(i, "OK" if ok else "FAIL", ip, round(ms,1), "recon", re_resolves, err)
        time.sleep(SLEEP)
