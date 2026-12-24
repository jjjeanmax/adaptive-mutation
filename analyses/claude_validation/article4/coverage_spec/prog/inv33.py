import sys, json, os
from collections import Counter, defaultdict
d = sys.argv[1]
J = os.path.join(d, "journals")
for fn in sorted(os.listdir(J)):
    p = os.path.join(J, fn)
    if not fn.endswith(".jsonl"):
        print(fn, "NONJSONL size", os.path.getsize(p), open(p, encoding="utf-8").read()[:200].replace("\n","|")); continue
    recs = [json.loads(l) for l in open(p, encoding="utf-8") if l.strip()]
    ev = Counter(r.get("event") for r in recs)
    st = recs[0]
    roles = {r.get("role") for r in recs}; clocks = {r.get("clock_id") for r in recs}
    print(fn, len(recs), roles, clocks, "fmt", st.get("journal_format"), "label", st.get("host_label"))
    print("   start.clocks:", json.dumps(st.get("clocks"))[:400])
    print("   events:", dict(ev))
    keys = Counter(k for r in recs for k in r)
    print("   common keys missing in some:", {k: len(recs)-v for k, v in keys.items() if v != len(recs) and k in ("perf_ns","mono_ns","wall_utc_ns","seq","mode")})
