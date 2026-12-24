import sys, json, os
J = os.path.join(sys.argv[1], "journals")
seen = set()
for fn in sorted(os.listdir(J)):
    if not fn.endswith(".jsonl"): continue
    for l in open(os.path.join(J, fn), encoding="utf-8"):
        r = json.loads(l)
        k = (r["role"], r["event"])
        if k in seen or r["event"] == "start": continue
        seen.add(k)
        print(json.dumps(r)[:420])
