import urllib.request, time, csv, os
OUT="/results/legit.csv"
TRIALS=int(os.getenv("TRIALS","40")); SLEEP=float(os.getenv("SLEEP","0.5"))
with open(OUT,"w",newline="") as f:
    w=csv.writer(f); w.writerow(["ts","step","ok","latency_ms","error"])
    for i in range(TRIALS):
        t0=time.time(); ok=0; err=""
        try:
            with urllib.request.urlopen("http://gateway:8080/resource", timeout=1.2) as r:
                r.read(); ok=1
        except Exception as e: err=type(e).__name__
        ms=(time.time()-t0)*1000
        w.writerow([time.time(),i,ok,round(ms,3),err]); f.flush()
        print(i,"OK" if ok else "FAIL",round(ms,1),err)
        time.sleep(SLEEP)
